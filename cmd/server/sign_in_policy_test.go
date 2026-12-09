package main

import (
	"net"
	"net/http/cookiejar"
	"reflect"
	"slices"
	"testing"

	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/internal/controlplane"
	"google.golang.org/grpc"
)

func TestConsoleSignInPolicyHTTP(t *testing.T) {
	const apiOrigin = "https://api.sign-in-tenant.example"
	resolver := &setupResolver{}
	resolver.addresses.Store([]net.IPAddr{{IP: net.ParseIP("127.0.0.1")}})
	originalNetwork := managementSetupNetwork
	managementSetupNetwork = func() controlplane.SetupNetwork {
		network := controlplane.DefaultSetupNetwork()
		network.Resolver = resolver
		return network
	}
	t.Cleanup(func() { managementSetupNetwork = originalNetwork })

	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		input := owner.tenantInput("Sign-in methods")
		input["application_origin"] = "https://sign-in-tenant.example"
		created, headers := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "sign-in-methods")
		path := headers.Get("Location")
		configurationPath := path + "/configuration"
		initial, headers := owner.request("GET", configurationPath, nil, 200)
		checkConsoleSignInPolicy(t, initial, map[string]any{}, []any{"google"})
		checkConsoleInvitationAvailability(owner, path, false, "password_disabled", "email_delivery_required", "invitation_url_required")

		body := passwordPolicyConfigurationInput(initial)
		body["api_base_url"] = apiOrigin
		etag := headers.Get("ETag")
		for _, malformed := range []any{nil, map[string]any{"apple": nil}, map[string]any{"other": true}, map[string]any{"password": "enabled"}} {
			body["sign_in_policy"] = malformed
			owner.request("PUT", configurationPath, body, 400, "If-Match", etag)
		}
		body["sign_in_policy"] = map[string]any{"apple": true}
		rejected, _ := owner.request("PUT", configurationPath, body, 422, "If-Match", etag)
		if rejected["code"] != "management.sign_in_provider_not_configured" {
			t.Fatalf("unexpected missing provider rejection: %v", rejected["code"])
		}
		body["sign_in_policy"] = map[string]any{"google": false}
		rejected, _ = owner.request("PUT", configurationPath, body, 422, "If-Match", etag)
		if rejected["code"] != "management.sign_in_provider_required" {
			t.Fatalf("unexpected last method rejection: %v", rejected["code"])
		}

		policy := map[string]any{"google": false, "password": true}
		body["sign_in_policy"] = policy
		owner.request("PUT", configurationPath, body, 428)
		owner.request("PUT", configurationPath, body, 403, "If-Match", etag, "X-TAuth-CSRF", "")
		other := owner
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		other.client = &client
		other.login("other-owner", "console-client")
		other.request("PUT", controlplane.OwnerPath, nil, 201)
		other.request("PUT", configurationPath, body, 404, "If-Match", etag)
		saved, headers := owner.request("PUT", configurationPath, body, 200, "If-Match", etag)
		checkConsoleSignInPolicy(t, saved, policy, []any{"password"})
		owner.request("PUT", configurationPath, body, 412, "If-Match", etag)
		if saved["google_web_client_id"] != initial["google_web_client_id"] {
			t.Fatal("disabling Google removed its configured client ID")
		}
		integration, activeHeaders := owner.request("GET", path+"/integration", nil, 200)
		if integration["revision"] != saved["revision"] || activeHeaders.Get("ETag") != headers.Get("ETag") || integration["api_base_url"] != apiOrigin {
			t.Fatalf("integration did not use the active revision: %v", integration)
		}
		if integration["browser_html"] != "" || integration["google_web_client_id"] != "" {
			t.Fatal("disabled Google web sign-in has a browser example")
		}
		if integration["setup_check_available"] != true {
			t.Fatal("HTTPS setup checks must be available without Google sign-in")
		}
		backend := integration["backend_configuration"].(map[string]any)
		if backend["TAUTH_TENANT_ID"] != created["id"] || backend["TAUTH_API_ORIGIN"] != integration["api_base_url"] {
			t.Fatalf("backend configuration missing after disabling Google: %v", backend)
		}
		routes := integration["auth_routes"].([]any)
		if !slices.Contains(routes, any("POST /auth/nonce")) || !slices.Contains(routes, any("GET /me")) || !slices.Contains(routes, any("POST /auth/password/login")) || slices.Contains(routes, any("POST /auth/google")) {
			t.Fatalf("unexpected auth routes after disabling Google: %v", routes)
		}
		setup, setupHeaders := owner.request("POST", path+"/setup-checks", map[string]any{"revision": saved["revision"]}, 201, "If-Match", activeHeaders.Get("ETag"), "Idempotency-Key", "password-only-setup")
		if setup["revision"] != saved["revision"] || setup["evidence"].([]any)[0].(map[string]any)["code"] != "destination_denied" {
			t.Fatalf("setup check did not inspect the password-only revision: %v", setup)
		}
		owner.request("GET", setupHeaders.Get("Location"), nil, 200)
		checkConsoleInvitationAvailability(owner, path, false, "email_delivery_required", "invitation_url_required")
		persisted := providerFile(owner, created["id"].(string))
		if persisted.GoogleWebClientID != initial["google_web_client_id"] {
			t.Fatal("active configuration did not retain Google setup")
		}

		delete(body, "sign_in_policy")
		body["session_ttl"] = "16m"
		body["local_development"] = true
		saved, headers = owner.request("PUT", configurationPath, body, 200, "If-Match", headers.Get("ETag"))
		checkConsoleSignInPolicy(t, saved, policy, []any{"password"})
		local, localHeaders := owner.request("GET", path+"/integration", nil, 200)
		if local["revision"] != saved["revision"] || localHeaders.Get("ETag") != headers.Get("ETag") || local["setup_check_available"] != false {
			t.Fatalf("local development must report unavailable setup checks for the active revision: %v", local)
		}
		if local["backend_configuration"].(map[string]any)["TAUTH_API_ORIGIN"] != apiOrigin || local["browser_html"] != "" {
			t.Fatalf("unexpected local development integration: %v", local)
		}
		denied, _ := owner.request("POST", path+"/setup-checks", map[string]any{"revision": saved["revision"]}, 422, "If-Match", localHeaders.Get("ETag"), "Idempotency-Key", "local-setup")
		if denied["code"] != "management.verified_https_destination_required" {
			t.Fatalf("unexpected local setup check rejection: %v", denied)
		}
		owner.request("GET", setupHeaders.Get("Location"), nil, 200)
		_, tenantHeaders := owner.request("GET", path, nil, 200)
		owner.request("PATCH", path, map[string]any{"state": "suspended"}, 200, "If-Match", tenantHeaders.Get("ETag"))
		checkConsoleInvitationAvailability(owner, path, false, "email_delivery_required", "invitation_url_required", "configuration_inactive")
		body["sign_in_policy"] = map[string]any{"google": false, "password": false}
		owner.request("PUT", configurationPath, body, 422, "If-Match", headers.Get("ETag"))
		for _, next := range []struct {
			policy       map[string]any
			requirements []string
		}{
			{map[string]any{"password": true}, []string{"email_delivery_required", "invitation_url_required", "configuration_inactive"}},
			{map[string]any{}, []string{"password_disabled", "email_delivery_required", "invitation_url_required", "configuration_inactive"}},
		} {
			body["sign_in_policy"] = next.policy
			saved, headers = owner.request("PUT", configurationPath, body, 200, "If-Match", headers.Get("ETag"))
			checkConsoleInvitationAvailability(owner, path, false, next.requirements...)
		}
		checkConsoleSignInPolicy(t, saved, map[string]any{}, []any{"google"})
		owner.request("POST", path+"/activations", map[string]any{"revision": saved["revision"]}, 201, "If-Match", headers.Get("ETag"), "Idempotency-Key", "resume-sign-in")
		owner.request("GET", path+"/integration", nil, 200)
	})
}

func TestConsoleSignInPolicyPreservesPendingProviderDraft(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		_, created := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Provider draft"), 201, "Idempotency-Key", "provider-draft-tenant")
		path := created.Get("Location")
		configurationPath := path + "/configuration"
		initial, activeHeaders := owner.request("GET", configurationPath, nil, 200)
		draft, draftHeaders := owner.request("PATCH", configurationPath+"/providers", map[string]any{"password": map[string]any{"enabled": true}}, 200, "If-Match", activeHeaders.Get("ETag"))
		body := passwordPolicyConfigurationInput(initial)
		body["session_ttl"] = "16m"
		rejected, _ := owner.request("PUT", configurationPath, body, 409, "If-Match", draftHeaders.Get("ETag"))
		if rejected["code"] != "management.configuration_draft_conflict" {
			t.Fatalf("unexpected unactivated provider rejection: %v", rejected["code"])
		}
		active, _ := owner.request("GET", path, nil, 200)
		if active["active_revision"] != initial["revision"] {
			t.Fatal("ordinary owner edit applied a pending provider revision")
		}
		// Requirements follow the latest saved revision, so the pending password draft counts.
		checkConsoleInvitationAvailability(owner, path, false, "email_delivery_required", "invitation_url_required", "configuration_inactive")
		owner.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201, "If-Match", draftHeaders.Get("ETag"), "Idempotency-Key", "provider-draft-activation")
		checkConsoleInvitationAvailability(owner, path, false, "email_delivery_required", "invitation_url_required")
		owner.request("PUT", configurationPath, body, 200, "If-Match", draftHeaders.Get("ETag"))
	})
}

func TestConsoleProviderPatchReportsSignInPolicyConflict(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		_, created := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Provider policy conflict"), 201, "Idempotency-Key", "provider-policy-conflict")
		path := created.Get("Location")
		configurationPath := path + "/configuration"
		initial, headers := owner.request("GET", configurationPath, nil, 200)
		draft, headers := owner.request("PATCH", configurationPath+"/providers", map[string]any{"password": map[string]any{"enabled": true}}, 200, "If-Match", headers.Get("ETag"))
		owner.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201, "If-Match", headers.Get("ETag"), "Idempotency-Key", "provider-policy-activation")
		body := passwordPolicyConfigurationInput(initial)
		body["sign_in_policy"] = map[string]any{"google": false}
		saved, headers := owner.request("PUT", configurationPath, body, 200, "If-Match", headers.Get("ETag"))
		checkConsoleSignInPolicy(t, saved, map[string]any{"google": false}, []any{"password"})
		rejected, _ := owner.request("PATCH", configurationPath+"/providers", map[string]any{"password": map[string]any{"enabled": false}}, 422, "If-Match", headers.Get("ETag"))
		if rejected["code"] != "management.sign_in_provider_required" {
			t.Fatalf("unexpected provider policy rejection: %v", rejected["code"])
		}
	})
}

func TestConsoleSignInPolicySurvivesProvisioning(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		credential, _ := owner.request("POST", controlplane.CredentialsPath, map[string]any{
			"app_id": owner.fixtureApp(), "name": "Sign-in policy deployment", "operations": []string{"read", "configure", "activate"}, "tenant_ids": []string{}, "allow_create": true,
		}, 201, "Idempotency-Key", "sign-in-policy-deployment")
		machine := owner
		client := *owner.client
		client.Jar = nil
		machine.client, machine.origin = &client, ""
		auth := []string{"Authorization", "Bearer " + credential["token"].(string)}
		_, created := machine.request("POST", controlplane.TenantsPath, map[string]any{"id": "provider-policy-app", "name": "Sign-in policy application"}, 201, append(auth, "Idempotency-Key", "provider-policy-app")...)
		path := created.Get("Location")
		configurationPath := path + "/configuration"
		_, current := machine.request("GET", configurationPath, nil, 200, auth...)
		desired := map[string]any{
			"id": "provider-policy-app", "display_name": "Sign-in policy application", "origins": []string{"http://localhost:9381"},
			"google_web_client_id": map[string]any{"resource": "private", "output": "client"},
			"jwt_signing_key":      map[string]any{"resource": "private", "output": "key"},
			"cookie":               map[string]any{"domain": "", "session_name": "provider_policy_session", "refresh_name": "provider_policy_refresh"},
		}
		contribution := map[string]any{
			"owner": "provider-policy-application", "id": "authentication", "kind": "tauth_tenant",
			"desired": map[string]any{"kind": "tauth_tenant", "id": "authentication", "capability": "tauth.tenants", "version": 1, "tenant": desired},
			"outputs": map[string]any{"google-web-client-id": map[string]any{"value": "provider-policy-client"}, "jwt-signing-key": map[string]any{"value": "provider-policy-signing-key"}},
		}
		provisioning := map[string]any{"generation": 1, "contribution": contribution}
		payload := map[string]any{"provisioning": provisioning}
		initial, current := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", current.Get("ETag"))...)
		machine.request("POST", path+"/activations", map[string]any{"revision": initial["revision"]}, 201, append(auth, "If-Match", current.Get("ETag"), "Idempotency-Key", "provider-policy-first-activation")...)

		policy := map[string]any{"google": false, "password": true}
		input := passwordPolicyConfigurationInput(initial)
		input["sign_in_policy"] = policy
		machine.request("PUT", configurationPath, input, 422, append(auth, "If-Match", current.Get("ETag"))...)
		updated, current := owner.request("PUT", configurationPath, input, 200, "If-Match", current.Get("ETag"))
		checkConsoleSignInPolicy(t, updated, policy, []any{"password"})
		replayed, replayHeaders := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", current.Get("ETag"))...)
		if replayed["revision"] != updated["revision"] || replayHeaders.Get("ETag") != current.Get("ETag") {
			t.Fatal("same-generation provisioning did not preserve the owner revision")
		}
		provisioning["generation"] = 2
		desired["display_name"] = "Second provider policy generation"
		draft, draftHeaders := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", current.Get("ETag"))...)
		checkConsoleSignInPolicy(t, draft, policy, []any{"password"})
		input["session_ttl"] = "16m"
		rejected, _ := owner.request("PUT", configurationPath, input, 409, "If-Match", draftHeaders.Get("ETag"))
		if rejected["code"] != "management.configuration_provisioning_pending" {
			t.Fatalf("ordinary owner edit reported %v for a pending provisioning revision", rejected["code"])
		}
		machine.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201, append(auth, "If-Match", draftHeaders.Get("ETag"), "Idempotency-Key", "provider-policy-second-activation")...)
		readback, _ := owner.request("GET", configurationPath, nil, 200)
		checkConsoleSignInPolicy(t, readback, policy, []any{"password"})
		file := providerFile(owner, "provider-policy-app")
		if file.GoogleWebClientID != "provider-policy-client" || file.SignInMethods().Google || !file.SignInMethods().Password {
			t.Fatal("reopened store did not retain the active policy and configured Google client")
		}
	})
}

func TestConsoleSignInPolicyPausesInvitations(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delivery := &mainRecordingNotificationService{requests: make(chan *grpcapi.NotificationRequest, 2)}
	server := grpc.NewServer()
	grpcapi.RegisterNotificationServiceServer(server, delivery)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	withManagementServicePingwin(t, consoleGoogleValidator{}, listener.Addr().String(), func(owner consoleHTTP) {
		tenant := owner.tenantInput("Password invitations")
		_, created := owner.request("POST", controlplane.TenantsPath, tenant, 201, "Idempotency-Key", "invitation-policy-tenant")
		path := created.Get("Location")
		configurationPath := path + "/configuration"
		initial, headers := owner.request("GET", configurationPath, nil, 200)
		input := passwordPolicyConfigurationInput(initial)
		input["sign_in_policy"] = map[string]any{"password": true}
		_, headers = owner.request("PUT", configurationPath, input, 200, "If-Match", headers.Get("ETag"))

		setupURL := tenant["application_origin"].(string) + "/invite"
		patch := map[string]any{"email_delivery": map[string]any{
			"api_key": "fixture-invitation-key", "password_invitation_url": setupURL,
		}}
		draft, headers := owner.request("PATCH", configurationPath+"/providers", patch, 200, "If-Match", headers.Get("ETag"))
		checkConsoleInvitationAvailability(owner, path, false, "configuration_inactive")
		owner.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201, "If-Match", headers.Get("ETag"), "Idempotency-Key", "activate-invitation-policy")
		checkConsoleInvitationAvailability(owner, path, true)
		invite, _ := owner.request("POST", path+"/invitations", map[string]any{"email": "invitee@example.com"}, 201, "Idempotency-Key", "invited-account")
		if invite["delivery_status"] != "queued" {
			t.Fatalf("expected queued delivery, got %v", invite["delivery_status"])
		}

		input["sign_in_policy"] = map[string]any{"password": false}
		_, headers = owner.request("PUT", configurationPath, input, 200, "If-Match", headers.Get("ETag"))
		checkConsoleInvitationAvailability(owner, path, false, "password_disabled")
		list, _ := owner.request("GET", path+"/invitations", nil, 200)
		items := list["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["id"] != invite["id"] {
			t.Fatal("disabling password sign-in changed invitation history")
		}
		blocked, _ := owner.request("POST", path+"/invitations", map[string]any{"email": "another@example.com"}, 409, "Idempotency-Key", "blocked-invited-account")
		if blocked["code"] != "management.invitations_not_enabled" || !reflect.DeepEqual(blocked["details"].(map[string]any)["requirements"], []any{"password_disabled"}) {
			t.Fatalf("unexpected invitation rejection: %v", blocked["code"])
		}
		providers, _ := owner.request("GET", configurationPath+"/providers", nil, 200)
		persistedDelivery := providers["email_delivery"].(map[string]any)
		if persistedDelivery["password_invitation_url"] != setupURL || persistedDelivery["key_configured"] != true {
			t.Fatal("disabling password sign-in changed configured delivery")
		}
		input["sign_in_policy"] = map[string]any{"password": true}
		owner.request("PUT", configurationPath, input, 200, "If-Match", headers.Get("ETag"))
		checkConsoleInvitationAvailability(owner, path, true)
	})
}

func checkConsoleSignInPolicy(t *testing.T, view map[string]any, policy map[string]any, providers []any) {
	t.Helper()
	if !reflect.DeepEqual(view["sign_in_policy"], policy) || !reflect.DeepEqual(view["providers"], providers) {
		t.Fatalf("sign-in policy = %v and providers = %v, want %v and %v", view["sign_in_policy"], view["providers"], policy, providers)
	}
}

func checkConsoleInvitationAvailability(owner consoleHTTP, path string, enabled bool, requirements ...string) {
	owner.t.Helper()
	collection, _ := owner.request("GET", path+"/invitations", nil, 200)
	expected := []any{}
	for _, requirement := range requirements {
		expected = append(expected, requirement)
	}
	if collection["enabled"] != enabled || !reflect.DeepEqual(collection["requirements"], expected) {
		owner.t.Fatalf("unexpected invitation availability: enabled=%v requirements=%v", collection["enabled"], collection["requirements"])
	}
}
