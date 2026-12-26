package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tyemirov/pingwin/pkg/grpcapi"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/invitationapi"
	"github.com/tyemirov/tauth/pkg/invitationclient"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestApplicationInvitationPolicyIsOwnerOnly(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		input := owner.tenantInput("Reviewer policy")
		tenant, created := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "policy-tenant")
		path := created.Get("Location") + "/application-invitations"
		policy, h := owner.request("GET", path, nil, 200)
		if policy["enabled"] != false || policy["credential_configured"] != false || h.Get("ETag") == "" {
			t.Fatal("tenant opted in without an owner decision")
		}
		machine, auth, _ := providerCredential(owner, input["app_id"].(string), tenant["id"].(string), []string{"read", "configure", "activate"}, "provisioner")
		machine.request("GET", path, nil, 403, auth...)
		action := map[string]string{"action": "enable"}
		headers := []string{"If-Match", h.Get("ETag"), "Idempotency-Key", "owner-decision"}
		machine.request("POST", path, action, 403, append(auth, headers...)...)
		owner.request("POST", path, action, 403, append(headers, "X-TAuth-CSRF", "")...)
		_, providers := owner.request("GET", created.Get("Location")+"/configuration/providers", nil, 200)
		for _, caller := range []struct {
			h    consoleHTTP
			auth []string
		}{{owner, nil}, {machine, auth}} {
			caller.h.request("PATCH", created.Get("Location")+"/configuration/providers", map[string]any{"password": map[string]bool{"application_invitations_enabled": true}}, 400, append(caller.auth, "If-Match", providers.Get("ETag"))...)
		}
		after, _ := owner.request("GET", path, nil, 200)
		if after["enabled"] != false || after["version"] != policy["version"] {
			t.Fatal("unauthorized change to invitation policy")
		}
	})
}

type invitationMailbox struct {
	mainRecordingNotificationService
	outcome atomic.Int32
	sends   atomic.Int32
	lookups atomic.Int32
	held    atomic.Bool
	refused atomic.Bool
	resume  chan struct{}
	aborted chan struct{}
}

func (m *invitationMailbox) SendNotification(ctx context.Context, request *grpcapi.NotificationRequest) (*grpcapi.NotificationResponse, error) {
	if m.refused.Load() {
		return nil, status.Error(codes.Unauthenticated, "invalid key")
	}
	id := fmt.Sprintf("notification-%d", m.sends.Add(1))
	m.requests <- request
	if m.held.Load() {
		select {
		case <-m.resume:
		case <-ctx.Done():
			close(m.aborted)
			return nil, ctx.Err()
		}
	}
	return &grpcapi.NotificationResponse{NotificationId: id, NotificationType: grpcapi.NotificationType_EMAIL, Status: grpcapi.Status_QUEUED}, nil
}

func (m *invitationMailbox) GetNotificationStatus(_ context.Context, request *grpcapi.GetNotificationStatusRequest) (*grpcapi.NotificationResponse, error) {
	m.lookups.Add(1)
	if request.GetNotificationId() != fmt.Sprintf("notification-%d", m.sends.Load()) {
		return nil, status.Error(codes.NotFound, "unknown delivery")
	}
	value := m.outcome.Load()
	if value < 0 {
		return nil, status.Error(codes.Unavailable, "lookup unavailable")
	}
	return &grpcapi.NotificationResponse{NotificationId: request.GetNotificationId(), NotificationType: grpcapi.NotificationType_EMAIL, Status: grpcapi.Status(value)}, nil
}

type reviewerTenant struct {
	owner, user                       consoleHTTP
	app, tenant, path, landing, reset string
	mail                              *invitationMailbox
}

func withReviewerTenant(t *testing.T, scenario func(reviewerTenant)) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mailbox := &invitationMailbox{mainRecordingNotificationService: mainRecordingNotificationService{requests: make(chan *grpcapi.NotificationRequest, 8)}, resume: make(chan struct{}), aborted: make(chan struct{})}
	mailbox.outcome.Store(int32(grpcapi.Status_SENT))
	server := grpc.NewServer()
	grpcapi.RegisterNotificationServiceServer(server, mailbox)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	withManagementServicePingwin(t, consoleGoogleValidator{}, listener.Addr().String(), func(owner consoleHTTP) {
		input := owner.tenantInput("Reviewer application")
		tenant, created := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "review-tenant")
		tenantID := tenant["id"].(string)
		path := created.Get("Location")
		providers := path + "/configuration/providers"
		_, tag := owner.request("GET", providers, nil, 200)
		origin := input["application_origin"].(string)
		landing, reset := origin+"/app/?auth=invitation", origin+"/app/?auth=reset"
		draft, headers := owner.request("PATCH", providers, map[string]any{
			"password":       map[string]bool{"enabled": true, "recovery_enabled": true},
			"email_delivery": map[string]string{"api_key": "local-mailbox", "password_invitation_url": landing, "password_reset_url": reset},
		}, 200, "If-Match", tag.Get("ETag"))
		owner.request("POST", path+"/activations", map[string]any{"revision": draft["revision"]}, 201, "If-Match", headers.Get("ETag"), "Idempotency-Key", "reviewer-activation")
		user := owner
		user.origin, user.tenant = origin, tenantID
		client := *owner.client
		client.Jar, _ = cookiejar.New(nil)
		user.client = &client
		scenario(reviewerTenant{owner: owner, user: user, app: input["app_id"].(string), tenant: tenantID, path: path, landing: landing, reset: reset, mail: mailbox})
	})
}

func (f reviewerTenant) policy(action, key string) string {
	f.owner.t.Helper()
	path := f.path + "/application-invitations"
	_, tag := f.owner.request("GET", path, nil, 200)
	body := map[string]string{"action": action}
	headers := []string{"Idempotency-Key", key, "If-Match", tag.Get("ETag")}
	result, h := f.owner.request("POST", path, body, 200, headers...)
	replay, rh := f.owner.request("POST", path, body, 200, headers...)
	if replay["credential"] != nil || replay["version"] != result["version"] || rh.Get("ETag") != h.Get("ETag") || h.Get("ETag") == "" {
		f.owner.t.Fatal("owner replay returned sensitive or inconsistent policy data")
	}
	token, _ := result["credential"].(string)
	if (action == "rotate") != (token != "") {
		f.owner.t.Fatal("unexpected credential visibility")
	}
	return token
}

func (f reviewerTenant) client(app, tenant, token string) *invitationclient.Client {
	f.owner.t.Helper()
	client, err := invitationclient.New(invitationclient.Options{BaseURL: f.owner.base, AppID: app, TenantID: tenant, Credential: token, HTTPClient: f.owner.client})
	if err != nil {
		f.owner.t.Fatal(err)
	}
	return client
}

func checkInvitationFailure(t *testing.T, err error, code int) {
	t.Helper()
	var actual *invitationclient.APIError
	if !errors.As(err, &actual) || actual.StatusCode != code {
		t.Fatalf("expected API failure %d, got %v", code, err)
	}
}

func TestApplicationInvitationService(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		ctx := t.Context()
		token := f.policy("rotate", "first")
		client := f.client(f.app, f.tenant, token)
		const email = "reviewer@example.com"
		_, err := client.Register(ctx, "request", email)
		checkInvitationFailure(t, err, 409)
		f.policy("enable", "allow")
		for _, other := range []*invitationclient.Client{f.client("wrong", f.tenant, token), f.client(f.app, "other", token)} {
			_, err := other.Register(ctx, "request", email)
			checkInvitationFailure(t, err, 401)
		}
		registered, err := client.Register(ctx, "request", " Reviewer@Example.com ")
		if err != nil || !registered.Enabled || registered.DeliveryStatus != "registered" || registered.Email != email || registered.ID == "" || registered.DeliveryAttemptID != "" {
			t.Fatalf("registration failed: %v", err)
		}
		same, err := client.Register(ctx, "request", email)
		if err != nil || same.ID != registered.ID {
			t.Fatalf("registration replay failed: %v", err)
		}
		_, err = client.Register(ctx, "request", "wrong@example.com")
		checkInvitationFailure(t, err, 409)
		_, err = client.Register(ctx, "duplicate", email)
		checkInvitationFailure(t, err, 409)
		f.owner.request("POST", f.path+"/invitations", map[string]string{"email": email}, 409, "Idempotency-Key", "manual")
		if len(f.mail.requests) != 0 {
			t.Fatal("registration sent a message")
		}
		f.policy("disable", "pause")
		_, err = client.Release(ctx, registered.ID, "delivery")
		checkInvitationFailure(t, err, 409)
		suspended, err := client.Status(ctx, registered.ID)
		if err != nil || suspended.Enabled || suspended.DeliveryStatus != "registered" {
			t.Fatalf("read paused invitation: %v", err)
		}
		f.policy("enable", "resume")
		replacement := f.client(f.app, f.tenant, f.policy("rotate", "second"))
		_, err = client.Status(ctx, registered.ID)
		checkInvitationFailure(t, err, 401)
		_, err = client.Release(ctx, registered.ID, "delivery")
		checkInvitationFailure(t, err, 401)
		_, err = replacement.Status(ctx, "absent")
		checkInvitationFailure(t, err, 404)
		sent, err := replacement.Release(ctx, registered.ID, "delivery")
		if err != nil || sent.DeliveryStatus != "queued" || sent.DeliveryAttemptID != "delivery" || sent.ID != registered.ID {
			t.Fatalf("release: %v", err)
		}
		setup := receivedAccountToken(t, f.mail.requests, email, f.landing)
		repeated, err := replacement.Release(ctx, registered.ID, "delivery")
		if err != nil || repeated.DeliveryStatus != "queued" || repeated.DeliveryAttemptID != "delivery" || len(f.mail.requests) != 0 {
			t.Fatalf("release replay: %v", err)
		}
		_, err = replacement.Release(ctx, registered.ID, "duplicate")
		checkInvitationFailure(t, err, 409)
		observed, err := replacement.Status(ctx, registered.ID)
		if err != nil || observed.DeliveryStatus != "sent" || observed.AcceptedAt != nil {
			t.Fatalf("read delivery: %v", err)
		}
		f.policy("revoke", "revoke")
		_, err = replacement.Status(ctx, registered.ID)
		checkInvitationFailure(t, err, 401)
		f.policy("disable", "closed")
		const accept = "/auth/password/invitation-acceptances"
		const reset = "/auth/password/reset/complete"
		password := map[string]string{"token": setup, "password": "Reviewer first password"}
		f.user.request("POST", reset, password, 401)
		original, _ := f.user.request("POST", accept, password, 200)
		f.user.request("POST", accept, password, 401)
		latest := f.client(f.app, f.tenant, f.policy("rotate", "third"))
		accepted, err := latest.Status(ctx, registered.ID)
		if err != nil || accepted.AcceptedAt == nil || accepted.Enabled {
			t.Fatalf("read acceptance: %v", err)
		}
		f.policy("enable", "open")
		_, err = latest.Register(ctx, "existing", email)
		checkInvitationFailure(t, err, 409)
		session, _ := f.user.request("GET", "/auth/session", nil, 200)
		if session["user_id"] == nil || session["user_id"] != original["user_id"] {
			t.Fatal("existing user's session changed")
		}
		other := f.user
		fresh := *other.client
		fresh.Jar, _ = cookiejar.New(nil)
		other.client = &fresh
		signedIn, _ := other.request("POST", "/auth/password/login", map[string]string{"email": email, "password": password["password"]}, 200)
		if signedIn["user_id"] != original["user_id"] {
			t.Fatal("existing password no longer signs in to the same account")
		}
		// Use a second, still pending registration. TAuth admits one reset
		// request per address per window, even when the address is unknown.
		pending, err := latest.Register(ctx, "still-pending", "still-pending@example.com")
		if err != nil {
			t.Fatal(err)
		}
		f.user.request("POST", "/auth/password/login", map[string]string{"email": pending.Email, "password": "Not a password"}, 401)
		var receipt map[string]any
		for _, address := range []string{pending.Email, "unknown@example.com", email} {
			reply, _ := f.user.request("POST", "/auth/password/reset/start", map[string]string{"email": address}, 202)
			if reply["status"] != "accepted" || (receipt != nil && !reflect.DeepEqual(reply, receipt)) {
				t.Fatal("reset response disclosed invitation or account state")
			}
			receipt = reply
		}
		recovery := map[string]string{"token": receivedAccountToken(t, f.mail.requests, email, f.reset), "password": "Reviewer changed password"}
		f.user.request("POST", accept, recovery, 401)
		restored, _ := f.user.request("POST", reset, recovery, 200)
		if restored["user_id"] != original["user_id"] {
			t.Fatal("reset changed identity")
		}
		if len(f.mail.requests) != 0 {
			t.Fatal("duplicate invitation email")
		}
	})
}

func TestApplicationInvitationDispatchReconciliation(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		ctx := t.Context()
		f.policy("enable", "allow")
		client := f.client(f.app, f.tenant, f.policy("rotate", "issue"))
		email := "recipient@example.com"
		pending, err := client.Register(ctx, "request", email)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = client.Release(ctx, pending.ID, "attempt-1"); err != nil {
			t.Fatal(err)
		}
		first := receivedAccountToken(t, f.mail.requests, email, f.landing)
		f.mail.outcome.Store(-1)
		unknown, err := client.Status(ctx, pending.ID)
		if err != nil || unknown.DeliveryStatus != "uncertain" {
			t.Fatalf("unknown outcome: %v", err)
		}
		_, err = client.Release(ctx, pending.ID, "attempt-2")
		checkInvitationFailure(t, err, 409)
		if len(f.mail.requests) != 0 {
			t.Fatal("resent on unavailable status")
		}
		f.mail.outcome.Store(int32(grpcapi.Status_CANCELLED))
		second, err := client.Release(ctx, pending.ID, "attempt-2")
		if err != nil || second.DeliveryAttemptID != "attempt-2" {
			t.Fatalf("replace failed delivery: %v", err)
		}
		secondToken := receivedAccountToken(t, f.mail.requests, email, f.landing)
		before := f.mail.lookups.Load()
		old, err := client.Release(ctx, pending.ID, "attempt-1")
		if err != nil || old.DeliveryStatus != "failed" || old.DeliveryAttemptID != "attempt-1" || len(f.mail.requests) != 0 {
			t.Fatalf("original receipt lost: %v", err)
		}
		if f.mail.lookups.Load() != before {
			t.Fatal("historical replay checked a different delivery")
		}
		f.mail.outcome.Store(int32(grpcapi.Status_SENT))
		current, err := client.Status(ctx, pending.ID)
		if err != nil || current.DeliveryStatus != "sent" || current.DeliveryAttemptID != "attempt-2" {
			t.Fatalf("historical replay changed the replacement: %v", err)
		}
		for _, challenge := range []struct {
			token  string
			status int
		}{{first, 401}, {secondToken, 200}} {
			f.user.request("POST", "/auth/password/invitation-acceptances", map[string]string{"token": challenge.token, "password": "Another passphrase"}, challenge.status)
		}
	})
}

func TestApplicationInvitationTransport(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		f.policy("enable", "allow")
		token := f.policy("rotate", "issuer")
		service, provisioning, _ := providerCredential(f.owner, f.app, f.tenant, []string{"read", "activate", "configure"}, "provisioning")
		path := invitationapi.CollectionPath(f.app, f.tenant)
		request := map[string]string{"email": "reviewer@example.com"}
		// Use a backend HTTP client with no cookies. The browser helper always adds
		// an Origin header, including an empty one, so omit it on the wire here.
		caller := *service.client
		call := func(want int, authorization string, body string, headers ...string) {
			t.Helper()
			r, err := http.NewRequestWithContext(t.Context(), "POST", f.owner.base+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", authorization)
			r.Header.Set("Idempotency-Key", "transport")
			r.Header.Set("Content-Type", "application/json")
			for i := 0; i < len(headers); i += 2 {
				r.Header.Set(headers[i], headers[i+1])
			}
			res, err := caller.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != want || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") || strings.Contains(string(raw), token) || strings.Contains(string(raw), "notification_id") || strings.Contains(string(raw), "token") {
				t.Fatalf("unexpected invitation response %d, expected %d", res.StatusCode, want)
			}
			if want == 201 && !strings.HasPrefix(res.Header.Get("Location"), path+"/") {
				t.Fatal("missing location")
			}
		}
		auth := "Bearer " + token
		body := `{"email":"reviewer@example.com"}`
		call(401, provisioning[1], body)
		call(403, auth, body, "Cookie", "browser=true")
		call(403, auth, body, "Origin", f.user.origin)
		call(400, auth, body, "Idempotency-Key", "invalid key")
		call(400, auth, `{"email":"reviewer@example.com","credits":1}`)
		call(201, auth, body)
		call(200, auth, body)
		service.request("POST", f.path+"/invitations", request, 401, "Authorization", auth, "Idempotency-Key", "no-owner")
		service.request("GET", f.path+"/application-invitations", nil, 401, "Authorization", auth)
	})
}

func TestApplicationInvitationFollowsActiveRevision(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		ctx := t.Context()
		client := f.client(f.app, f.tenant, f.policy("rotate", "issue"))
		machine, auth, _ := providerCredential(f.owner, f.app, f.tenant, []string{"read", "configure", "activate"}, "settings")
		path := f.path + "/configuration"
		config, headers := machine.request("GET", path, nil, 200, auth...)
		change := passwordPolicyConfigurationInput(config)
		change["application_invitations_enabled"] = true
		machine.request("PUT", path, change, 400, append(auth, "If-Match", headers.Get("ETag"))...)
		delete(change, "application_invitations_enabled")
		change["password_policy"] = map[string]int{"minimum_length": 8}
		machine.request("PUT", path, change, 422, append(auth, "If-Match", headers.Get("ETag"))...)
		delivery := map[string]any{"email_delivery": map[string]string{"password_reset_url": f.reset + "&source=account"}}
		updated, headers := machine.request("PATCH", path+"/providers", delivery, 200, append(auth, "If-Match", headers.Get("ETag"))...)
		machine.request("POST", f.path+"/activations", map[string]any{"revision": updated["revision"]}, 201, append(auth, "If-Match", headers.Get("ETag"), "Idempotency-Key", "activate-policy")...)
		const email = "settings@example.com"
		_, err := client.Register(ctx, "request", email)
		checkInvitationFailure(t, err, 409)
		f.policy("enable", "allow")
		registered, err := client.Register(ctx, "request", email)
		if err != nil {
			t.Fatal(err)
		}
		// Provider edits are drafts until activated. Neither this provisioning
		// credential nor a later activation can grant application authority.
		_, tag := machine.request("GET", path+"/providers", nil, 200, auth...)
		off, tag := machine.request("PATCH", path+"/providers", map[string]any{"password": map[string]bool{"enabled": false}}, 200, append(auth, "If-Match", tag.Get("ETag"))...)
		before, err := client.Status(ctx, registered.ID)
		if err != nil || !before.Enabled {
			t.Fatalf("unactivated edit changed permissions: %v", err)
		}
		machine.request("POST", f.path+"/activations", map[string]any{"revision": off["revision"]}, 201, append(auth, "If-Match", tag.Get("ETag"), "Idempotency-Key", "activate-pause")...)
		paused, err := client.Status(ctx, registered.ID)
		if err != nil || paused.Enabled {
			t.Fatalf("activated edit failed to suspend delivery: %v", err)
		}
		_, err = client.Release(ctx, registered.ID, "first")
		checkInvitationFailure(t, err, 409)
		policy, _ := f.owner.request("GET", f.path+"/application-invitations", nil, 200)
		if policy["enabled"] != true || len(f.mail.requests) != 0 {
			t.Fatal("provider configuration changed the owner grant or sent an invitation")
		}
	})
}

func TestApplicationInvitationHTTPMethods(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		f.policy("enable", "allow")
		token := f.policy("rotate", "issue")
		registered, err := f.client(f.app, f.tenant, token).Register(t.Context(), "one", "test@example.com")
		if err != nil {
			t.Fatal(err)
		}
		collection := invitationapi.CollectionPath(f.app, f.tenant)
		item := collection + "/" + registered.ID
		client := &http.Client{Transport: f.owner.client.Transport}
		for _, c := range []struct{ path, disallowed, allow string }{
			{collection, "GET", "POST, OPTIONS"},
			{item, "DELETE", "GET, HEAD, OPTIONS"},
			{item + "/releases", "PUT", "POST, OPTIONS"},
		} {
			for method, want := range map[string]int{c.disallowed: 405, "OPTIONS": 204} {
				req, err := http.NewRequestWithContext(t.Context(), method, f.owner.base+c.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				response, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				payload, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != want || response.Header.Get("Allow") != c.allow || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") || (want == 405 && !strings.Contains(string(payload), "management.method_not_allowed")) {
					t.Fatalf("%s: got %d with Allow %q, want %d with %q", method, response.StatusCode, response.Header.Get("Allow"), want, c.allow)
				}
			}
		}
	})
}

func TestApplicationInvitationPingwinRetry(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		f.policy("enable", "allow")
		client := f.client(f.app, f.tenant, f.policy("rotate", "issue"))
		ctx := t.Context()
		pending, err := client.Register(ctx, "one", "retry@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Release(ctx, pending.ID, "first"); err != nil {
			t.Fatal(err)
		}
		original := receivedAccountToken(t, f.mail.requests, pending.Email, f.landing)
		for _, state := range []struct {
			result grpcapi.Status
			want   string
		}{{grpcapi.Status_ERRORED, "uncertain"}, {grpcapi.Status_SENT, "sent"}} {
			f.mail.outcome.Store(int32(state.result))
			current, err := client.Status(ctx, pending.ID)
			if err != nil || current.DeliveryStatus != state.want {
				t.Fatalf("status after %s: got %q, want %q (%v)", state.result, current.DeliveryStatus, state.want, err)
			}
			_, err = client.Release(ctx, pending.ID, "second")
			checkInvitationFailure(t, err, 409)
			if len(f.mail.requests) != 0 {
				t.Fatal("issued another setup link while Pingwin might deliver the first")
			}
		}
		f.user.request("POST", "/auth/password/invitation-acceptances", map[string]string{"token": original, "password": "Original setup password"}, 200)
	})
}

func TestApplicationInvitationSurvivesCallerDisconnect(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		f.policy("enable", "allow")
		client := f.client(f.app, f.tenant, f.policy("rotate", "issue"))
		pending, err := client.Register(t.Context(), "one", "disconnect@example.com")
		if err != nil {
			t.Fatal(err)
		}
		f.mail.held.Store(true)
		ctx, disconnect := context.WithCancel(t.Context())
		defer disconnect()
		released := make(chan error, 1)
		go func() {
			_, err := client.Release(ctx, pending.ID, "first")
			released <- err
		}()
		setup := receivedAccountToken(t, f.mail.requests, pending.Email, f.landing)
		disconnect()
		if err := <-released; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller did not disconnect: %v", err)
		}
		select {
		case <-f.mail.aborted:
			t.Fatal("caller disconnect aborted a committed send")
		case <-time.After(500 * time.Millisecond):
		}
		f.mail.held.Store(false)
		close(f.mail.resume)
		current, err := client.Status(t.Context(), pending.ID)
		for deadline := time.Now().Add(5 * time.Second); err == nil && current.DeliveryStatus == "sending" && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
			current, err = client.Status(t.Context(), pending.ID)
		}
		if err != nil || current.DeliveryStatus != "sent" || current.DeliveryAttemptID != "first" {
			t.Fatalf("delivery receipt lost: %q %v", current.DeliveryStatus, err)
		}
		if _, err := client.Release(t.Context(), pending.ID, "first"); err != nil || f.mail.sends.Load() != 1 {
			t.Fatalf("replay after disconnect: %d sends, %v", f.mail.sends.Load(), err)
		}
		f.user.request("POST", "/auth/password/invitation-acceptances", map[string]string{"token": setup, "password": "Disconnected setup password"}, 200)
	})
}

func TestApplicationInvitationUsesProvisionedSetupPage(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		credential, _ := f.owner.request("POST", "/api/management/provisioning-credentials", map[string]any{
			"app_id": f.app, "name": "Invitation Gateway", "operations": []string{"read", "configure", "activate"}, "tenant_ids": []string{}, "allow_create": true,
		}, 201, "Idempotency-Key", "invitation-gateway")
		machine := f.owner
		transport := *f.owner.client
		transport.Jar = nil
		machine.client, machine.origin = &transport, ""
		auth := []string{"Authorization", "Bearer " + credential["token"].(string)}
		const id, origin = "invitation-gateway-app", "https://provisioned.example.com"
		_, created := machine.request("POST", controlplane.TenantsPath, map[string]any{"id": id, "name": "Provisioned reviews"}, 201, append(auth, "Idempotency-Key", id)...)
		path := created.Get("Location")
		_, tag := machine.request("GET", path+"/configuration", nil, 200, auth...)
		reference := func(output string) map[string]string {
			return map[string]string{"resource": "private", "output": output}
		}
		landing := origin + "/invitation"
		contribution := map[string]any{
			"owner": "invitation-application", "id": "authentication", "kind": "tauth_tenant",
			"desired": map[string]any{"kind": "tauth_tenant", "id": "authentication", "capability": "tauth.tenants", "version": 1, "tenant": map[string]any{
				"id": id, "display_name": "Provisioned reviews", "origins": []string{origin},
				"google_web_client_id": reference("client"), "jwt_signing_key": reference("key"),
				"cookie":        map[string]string{"domain": "", "session_name": "invitation_session", "refresh_name": "invitation_refresh"},
				"password_auth": map[string]bool{"enabled": true},
				"account_management": map[string]any{"enabled": false, "email_delivery": map[string]any{
					"api_key": reference("mail"), "password_invitation_url": " " + landing + " ",
				}},
			}},
			"outputs": map[string]any{
				"google-web-client-id": map[string]string{"value": "invitation-client"}, "jwt-signing-key": map[string]string{"value": "invitation-signing-key"},
				"email-delivery-api-key": map[string]string{"value": "local-mailbox"},
			},
		}
		saved, tag := machine.request("PUT", path+"/configuration", map[string]any{"provisioning": map[string]any{"generation": 1, "contribution": contribution}}, 200, append(auth, "If-Match", tag.Get("ETag"))...)
		machine.request("POST", path+"/activations", map[string]any{"revision": saved["revision"]}, 201, append(auth, "If-Match", tag.Get("ETag"), "Idempotency-Key", "invitation-activation")...)
		f.path, f.tenant = path, id
		f.policy("enable", "provisioned-allow")
		client := f.client(f.app, f.tenant, f.policy("rotate", "provisioned-issue"))
		pending, err := client.Register(t.Context(), "one", "provisioned@example.com")
		if err != nil {
			t.Fatal(err)
		}
		sent, err := client.Release(t.Context(), pending.ID, "first")
		if err != nil || sent.DeliveryStatus != "queued" {
			t.Fatalf("release: %q %v", sent.DeliveryStatus, err)
		}
		receivedAccountToken(t, f.mail.requests, pending.Email, landing)
	})
}

func TestApplicationInvitationReplacesRefusedManualInvitation(t *testing.T) {
	withReviewerTenant(t, func(f reviewerTenant) {
		f.policy("enable", "allow")
		client := f.client(f.app, f.tenant, f.policy("rotate", "issue"))
		for _, test := range []struct {
			email   string
			refused bool
			status  string
		}{{"refused@example.com", true, "failed"}, {"delivered@example.com", false, "queued"}} {
			f.mail.refused.Store(test.refused)
			manual, _ := f.owner.request("POST", f.path+"/invitations", map[string]string{"email": test.email}, 201, "Idempotency-Key", test.status)
			if manual["delivery_status"] != test.status {
				t.Fatalf("manual delivery status = %v, want %s", manual["delivery_status"], test.status)
			}
		}
		receivedAccountToken(t, f.mail.requests, "delivered@example.com", f.landing)
		_, err := client.Register(t.Context(), "delivered", "delivered@example.com")
		checkInvitationFailure(t, err, 409)
		registered, err := client.Register(t.Context(), "refused", "refused@example.com")
		if err != nil {
			t.Fatalf("undelivered manual invitation blocked registration: %v", err)
		}
		if _, err := client.Release(t.Context(), registered.ID, "first"); err != nil {
			t.Fatal(err)
		}
		setup := receivedAccountToken(t, f.mail.requests, registered.Email, f.landing)
		f.user.request("POST", "/auth/password/invitation-acceptances", map[string]string{"token": setup, "password": "Replacement setup password"}, 200)
	})
}
