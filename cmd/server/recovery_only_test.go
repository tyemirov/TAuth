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

func receivedAccountToken(t *testing.T, mailbox <-chan *grpcapi.NotificationRequest, recipient, landing string) string {
	t.Helper()
	select {
	case mail := <-mailbox:
		if mail.Recipient != recipient {
			t.Fatal("unexpected account email recipient")
		}
		for _, field := range strings.Fields(mail.Message) {
			if fragment, matched := strings.CutPrefix(field, landing+"#"); matched {
				params, err := url.ParseQuery(fragment)
				if err == nil && params.Get("token") != "" {
					return params.Get("token")
				}
			}
		}
		t.Fatal("account email lacks a token on the configured page")
	case <-time.After(5 * time.Second):
		t.Fatal("test stopped before receipt of account email")
	}
	return ""
}

func TestRecoveryOnlyProviderActivation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mailbox := make(chan *grpcapi.NotificationRequest, 2)
	server := grpc.NewServer()
	grpcapi.RegisterNotificationServiceServer(server, &mainRecordingNotificationService{requests: mailbox})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	withManagementServicePingwin(t, consoleGoogleValidator{}, listener.Addr().String(), func(owner consoleHTTP) {
		input := owner.tenantInput("Recovery application")
		tenant, created := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "recovery-tenant")
		tenantPath := created.Get("Location")
		providers := tenantPath + "/configuration/providers"
		origin := input["application_origin"].(string)
		setupPage := origin + "/app/?auth=invitation"
		resetPage := origin + "/app/?auth=reset"
		_, current := owner.request("GET", providers, nil, 200)
		patch := map[string]any{
			"password":       map[string]bool{"enabled": true},
			"email_delivery": map[string]string{"api_key": "fixture-mailbox", "password_invitation_url": setupPage},
		}
		activate := func(draft map[string]any, etag, key string) {
			t.Helper()
			owner.request("POST", tenantPath+"/activations", map[string]any{"revision": draft["revision"]}, 201,
				"If-Match", etag, "Idempotency-Key", key)
		}
		initial, headers := owner.request("PATCH", providers, patch, 200, "If-Match", current.Get("ETag"))
		activate(initial, headers.Get("ETag"), "enable-invitations")
		const recipient = "reviewer@example.com"
		request := map[string]string{"email": recipient}
		owner.request("POST", tenantPath+"/invitations", request, 201, "Idempotency-Key", "invite-reviewer")
		application := owner
		application.origin = origin
		application.tenant = tenant["id"].(string)
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		application.client = &client
		setupToken := receivedAccountToken(t, mailbox, recipient, setupPage)
		profile, _ := application.request("POST", "/auth/password/invitation-acceptances",
			map[string]string{"token": setupToken, "password": "Original passphrase"}, 200)

		const start = "/auth/password/reset/start"
		const complete = "/auth/password/reset/complete"
		application.request("POST", start, request, 404)
		patch = map[string]any{"password": map[string]bool{"recovery_enabled": true}}
		owner.request("PATCH", providers, patch, 422, "If-Match", headers.Get("ETag"))
		patch["email_delivery"] = map[string]string{"password_reset_url": "https://other.example.com/reset"}
		owner.request("PATCH", providers, patch, 422, "If-Match", headers.Get("ETag"))
		patch["email_delivery"] = map[string]string{"password_reset_url": resetPage}
		draft, draftHeaders := owner.request("PATCH", providers, patch, 200, "If-Match", headers.Get("ETag"))
		password := draft["password"].(map[string]any)
		delivery := draft["email_delivery"].(map[string]any)
		if password["recovery_enabled"] != true || password["account_management_enabled"] != false ||
			delivery["key_configured"] != true || delivery["password_invitation_url"] != setupPage || delivery["password_reset_url"] != resetPage {
			t.Fatal("recovery draft did not preserve invitation-only access")
		}
		application.request("POST", start, request, 404)
		activate(draft, draftHeaders.Get("ETag"), "enable-recovery")
		for _, path := range []string{"/auth/password/signup", "/auth/password/verify-email", "/auth/account/password/link/start", "/auth/account/disable"} {
			application.request("POST", path, request, 404)
		}
		unknown, _ := application.request("POST", start, map[string]string{"email": "unknown@example.com"}, 202)
		known, _ := application.request("POST", start, request, 202)
		if !reflect.DeepEqual(known, unknown) || known["status"] != "accepted" {
			t.Fatal("recovery response disclosed account eligibility")
		}
		reset := map[string]string{"token": receivedAccountToken(t, mailbox, recipient, resetPage), "password": "Changed passphrase"}
		updated, _ := application.request("POST", complete, reset, 200)
		if updated["user_id"] == nil || updated["user_id"] != profile["user_id"] {
			t.Fatal("reset changed the application subject")
		}
		application.request("POST", complete, reset, 401)
		client.Jar, _ = cookiejar.New(nil)
		application.request("POST", "/auth/password/login", map[string]string{"email": recipient, "password": reset["password"]}, 200)
		client.Jar, _ = cookiejar.New(nil)
		application.request("POST", "/auth/password/login", map[string]string{"email": recipient, "password": "Original passphrase"}, 401)
		off, offHeaders := owner.request("PATCH", providers, map[string]any{"password": map[string]bool{"recovery_enabled": false}}, 200, "If-Match", draftHeaders.Get("ETag"))
		activate(off, offHeaders.Get("ETag"), "disable-recovery")
		application.request("POST", start, request, 404)
		application.request("POST", complete, reset, 404)
	})
}
