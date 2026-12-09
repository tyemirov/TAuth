package main

import (
	"net"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/internal/controlplane"
	"google.golang.org/grpc"
)

func TestManagementInvitationRequiresEnabledTenant(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		input := owner.tenantInput("Invitation settings")
		tenant, header := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "invitation-tenant")
		invitationsPath := header.Get("Location") + "/invitations"
		list, _ := owner.request("GET", invitationsPath, nil, 200)
		if list["enabled"] != false || len(list["items"].([]any)) != 0 {
			t.Fatalf("unexpected invitation collection: %v", list)
		}
		invite := map[string]any{"email": "creator@example.com"}
		owner.request("POST", invitationsPath, invite, 409, "Idempotency-Key", "invite-one")
		owner.request("POST", invitationsPath, invite, 403, "Idempotency-Key", "invite-one", "X-TAuth-CSRF", "")
		tenantID := tenant["id"].(string)
		provisioner, auth, _ := providerCredential(owner, input["app_id"].(string), tenantID, []string{"read", "configure"}, "invitation-machine")
		provisioner.request("POST", invitationsPath, invite, 403, append(auth, "Idempotency-Key", "invite-machine")...)
	})
}

func TestManagementInvitationCompletesWithNormalSession(t *testing.T) {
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
		input := owner.tenantInput("Invitation application")
		tenant, created := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "invited-application")
		tenantPath := created.Get("Location")
		invitationsPath := tenantPath + "/invitations"
		providersPath := tenantPath + "/configuration/providers"
		_, providers := owner.request("GET", providersPath, nil, 200)
		origin := input["application_origin"].(string)
		landing := origin + "/app/?auth=invitation"
		emailDelivery := map[string]any{
			"api_key":                 "fixture-invitation-tenant-key",
			"password_invitation_url": "https://other.example.com/app/",
		}
		patch := map[string]any{
			"password":       map[string]bool{"enabled": true},
			"email_delivery": emailDelivery,
		}
		for _, invalid := range []string{
			"https://other.example.com/app/", landing + "#", origin + "@localhost:19091/app/",
		} {
			emailDelivery["password_invitation_url"] = invalid
			owner.request("PATCH", providersPath, patch, 422, "If-Match", providers.Get("ETag"))
		}
		emailDelivery["password_invitation_url"] = landing
		draft, draftHeaders := owner.request("PATCH", providersPath, patch, 200, "If-Match", providers.Get("ETag"))
		recipient := map[string]any{"email": " Invitee@Example.Com "}
		pending, _ := owner.request("POST", invitationsPath, recipient, 409, "Idempotency-Key", "before-activation")
		if !reflect.DeepEqual(pending["details"], map[string]any{"requirements": []any{"configuration_inactive"}}) {
			t.Fatalf("unexpected pending invitation rejection: %v", pending)
		}
		owner.request("POST", tenantPath+"/activations", map[string]any{"revision": draft["revision"]}, 201, "If-Match", draftHeaders.Get("ETag"), "Idempotency-Key", "active-invitations")
		collection, _ := owner.request("GET", invitationsPath, nil, 200)
		if collection["enabled"] != true {
			t.Fatalf("invitation configuration did not activate: %v", collection)
		}
		invitation, headers := owner.request("POST", invitationsPath, recipient, 201, "Idempotency-Key", "invitation-one")
		if invitation["email"] != "invitee@example.com" || invitation["delivery_status"] != "queued" || invitation["notification_id"] != "notification-one" {
			t.Fatalf("unexpected invitation metadata: %v", invitation)
		}
		if _, exposed := invitation["token"]; exposed {
			t.Fatal("owner response exposed an invitation secret")
		}
		var token string
		select {
		case mail := <-delivery.requests:
			if mail.Recipient != "invitee@example.com" || !strings.Contains(mail.Subject, "Invitation application") {
				t.Fatal("wrong invitation recipient or product")
			}
			for _, candidate := range strings.Fields(mail.Message) {
				if strings.HasPrefix(candidate, landing+"#") {
					link, parseErr := url.Parse(candidate)
					if parseErr != nil {
						t.Fatal(parseErr)
					}
					fragment, parseErr := url.ParseQuery(link.Fragment)
					if parseErr != nil {
						t.Fatal(parseErr)
					}
					token = fragment.Get("token")
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Pingwin did not receive the invitation")
		}
		if token == "" {
			t.Fatal("email is missing the configured setup URL and fragment")
		}
		owner.request("POST", invitationsPath, recipient, 200, "Idempotency-Key", "invitation-one")
		owner.request("POST", invitationsPath, recipient, 409, "Idempotency-Key", "duplicate-invitation")
		owner.request("POST", invitationsPath, map[string]any{"email": "other@example.com"}, 409, "Idempotency-Key", "invitation-one")
		select {
		case <-delivery.requests:
			t.Fatal("duplicate invitation sent another email")
		default:
		}

		invited := owner
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		invited.client = &client
		invited.origin = origin
		invited.tenant = tenant["id"].(string)
		authPath := "/auth/password/invitation-acceptances"
		invited.request("GET", authPath, nil, 404)
		invited.request("GET", "/api/me", nil, 401)
		invited.request("POST", "/auth/password/signup", map[string]any{"email": "invitee@example.com", "password": "correct horse battery staple"}, 404)
		const chosenPassword = "ab"
		invited.request("POST", authPath, map[string]any{"token": "wrong", "password": chosenPassword}, 401)
		rejected, rejectionHeaders := invited.request("POST", authPath, map[string]any{
			"token": token, "password": chosenPassword, "password_policy": map[string]any{},
		}, 400)
		if rejected["error"] != "invalid_json" || len(rejectionHeaders.Values("Set-Cookie")) != 0 {
			t.Fatal("an unexpected policy field must be rejected without a session")
		}
		accepted, _ := invited.request("POST", authPath, map[string]any{"token": token, "password": chosenPassword}, 200)
		if accepted["user_id"] == "" || accepted["user_id"] == nil {
			t.Fatal("acceptance did not return a signed-in profile")
		}
		invited.request("GET", "/api/me", nil, 200)
		invited.request("POST", authPath, map[string]any{"token": token, "password": "a second different password"}, 401)
		readback, _ := owner.request("GET", headers.Get("Location"), nil, 200)
		if readback["accepted_at"] == nil || readback["id"] != invitation["id"] {
			t.Fatalf("acceptance state not persisted: %v", readback)
		}
		client.Jar, _ = cookiejar.New(nil)
		signedIn, _ := invited.request("POST", "/auth/password/login", map[string]any{"email": "invitee@example.com", "password": chosenPassword}, 200)
		if signedIn["user_id"] != accepted["user_id"] {
			t.Fatal("password login returned a different application subject")
		}
	})
}
