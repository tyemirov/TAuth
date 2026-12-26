package invitationclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tyemirov/tauth/pkg/invitationclient"
)

const (
	testCredential = "tauth_fixture_credential"
	collection     = "/api/management/application-invitations/apps/example-app/tenants/ps/invitations"
	testID         = "abc_DEF-123"
	testEmail      = "reviewer+pilot@example.com"
	registered     = `{"id":"abc_DEF-123","email":"reviewer+pilot@example.com","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-02T00:00:00Z","delivery_status":"registered","enabled":true,"expired":false}`
)

func optionsFor(baseURL string, client *http.Client) invitationclient.Options {
	return invitationclient.Options{BaseURL: baseURL, AppID: "example-app", TenantID: "ps", Credential: testCredential, HTTPClient: client}
}

func newClient(t *testing.T, options invitationclient.Options) *invitationclient.Client {
	t.Helper()
	client, err := invitationclient.New(options)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestInvitationClientProtocol(t *testing.T) {
	const released = `{"id":"abc_DEF-123","email":"reviewer+pilot@example.com","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-03T01:00:00Z","delivery_status":"queued","delivery_attempt_id":"attempt-1","enabled":true,"expired":false}`
	const accepted = `{"id":"abc_DEF-123","email":"reviewer+pilot@example.com","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-03T01:00:00Z","delivery_status":"sent","delivery_attempt_id":"attempt-1","accepted_at":"2026-01-01T02:00:00Z","enabled":false,"expired":false}`
	steps := []struct {
		method, path, key, body string
		status                  int
		response                string
	}{
		{"POST", collection, "operation-1", `{"email":"reviewer+pilot@example.com"}`, 201, registered},
		{"POST", collection, "operation-1", `{"email":"reviewer+pilot@example.com"}`, 200, registered},
		{"POST", collection + "/" + testID + "/releases", "attempt-1", "{}", 201, released},
		{"POST", collection + "/" + testID + "/releases", "attempt-1", "{}", 200, released},
		{"GET", collection + "/" + testID, "", "", 200, accepted},
	}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := int(calls.Add(1)) - 1
		if call >= len(steps) {
			t.Error("unexpected extra call")
			w.WriteHeader(500)
			return
		}
		want := steps[call]
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != want.method || r.RequestURI != want.path || r.Header.Get("Idempotency-Key") != want.key || string(body) != want.body {
			t.Errorf("wrong request at step %d", call)
		}
		if r.Header.Get("Authorization") != "Bearer "+testCredential || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" || r.Header.Get("Accept") != "application/json" {
			t.Error("wrong backend credentials or request headers")
		}
		if r.Method == "POST" && r.Header.Get("Content-Type") != "application/json" {
			t.Error("missing JSON content type")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(want.status)
		_, _ = io.WriteString(w, want.response)
	}))
	defer server.Close()
	httpClient := server.Client()
	jar, _ := cookiejar.New(nil)
	origin, _ := url.Parse(server.URL)
	jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "private"}})
	httpClient.Jar = jar
	client := newClient(t, optionsFor(server.URL+"/", httpClient))
	for range 2 {
		invitation, err := client.Register(t.Context(), "operation-1", "  Reviewer+Pilot@EXAMPLE.COM  ")
		if err != nil || invitation.ID != testID || invitation.Email != testEmail || invitation.DeliveryStatus != "registered" || !invitation.Enabled || invitation.ExpiresAt.Sub(invitation.CreatedAt) != 24*time.Hour {
			t.Fatalf("registration response: %+v, %v", invitation, err)
		}
	}
	for range 2 {
		receipt, err := client.Release(t.Context(), testID, "attempt-1")
		if err != nil || receipt.DeliveryAttemptID != "attempt-1" || receipt.DeliveryStatus != "queued" || receipt.AcceptedAt != nil {
			t.Fatalf("release response: %+v, %v", receipt, err)
		}
	}
	current, err := client.Status(t.Context(), testID)
	if err != nil || current.Enabled || current.AcceptedAt == nil || current.AcceptedAt.Hour() != 2 || current.DeliveryStatus != "sent" {
		t.Fatalf("status response: %+v, %v", current, err)
	}
	if httpClient.Jar != jar || calls.Load() != int32(len(steps)) {
		t.Fatal("unexpected client mutation or call count")
	}
}

func TestInvitationClientRejectsUnsafeInputs(t *testing.T) {
	for _, origin := range []string{"", "https://", "http://service.example", "http://localhost.example", "https://user:secret@example.com", "https://example.com/path", "https://example.com?token", "https://example.com?", "https://example.com#token", "https://example.com#", "https://example.com:0", "https://example.com:99999", "https://example.com:", "https://example.com/%2f", "ftp://127.0.0.1"} {
		if _, err := invitationclient.New(optionsFor(origin, nil)); !errors.Is(err, invitationclient.ErrInvalidOptions) {
			t.Errorf("unsafe origin accepted: %q", origin)
		}
	}
	for _, origin := range []string{"http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost", "https://tauth.example.com/"} {
		newClient(t, optionsFor(origin, nil))
	}
	options := optionsFor("https://tauth.example.com", nil)
	for _, invalid := range []string{"", ".", "..", "../other", "%2f", "a?b", "u/v", "a b", "a#b", "a\r\nInjected"} {
		bad := options
		bad.TenantID = invalid
		if _, err := invitationclient.New(bad); !errors.Is(err, invitationclient.ErrInvalidOptions) {
			t.Errorf("invalid tenant ID accepted: %q", invalid)
		}
		bad = options
		bad.AppID = invalid
		if _, err := invitationclient.New(bad); !errors.Is(err, invitationclient.ErrInvalidOptions) {
			t.Errorf("invalid App ID accepted: %q", invalid)
		}
	}
	for _, secret := range []string{"", "bearer abc", "token\r\ninjected", "trailing "} {
		bad := options
		bad.Credential = secret
		if _, err := invitationclient.New(bad); !errors.Is(err, invitationclient.ErrInvalidOptions) {
			t.Error("invalid credential accepted")
		}
	}
	options.HTTPClient = &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid request reached transport")
		return nil, nil
	})}
	client := newClient(t, options)
	for _, invalid := range []string{"", " ", "key\ninjected", strings.Repeat("a", 129)} {
		if _, err := client.Register(t.Context(), invalid, testEmail); !errors.Is(err, invitationclient.ErrInvalidRequest) {
			t.Errorf("invalid registration key accepted: %q", invalid)
		}
		if _, err := client.Release(t.Context(), testID, invalid); !errors.Is(err, invitationclient.ErrInvalidRequest) {
			t.Errorf("invalid attempt ID accepted: %q", invalid)
		}
	}
	for _, invalid := range []string{"", "Name <user@example.com>", "no-mailbox", "a@b.com, b@c.com"} {
		if _, err := client.Register(t.Context(), "op", invalid); !errors.Is(err, invitationclient.ErrInvalidRequest) {
			t.Errorf("invalid email accepted: %q", invalid)
		}
	}
	if _, err := client.Status(t.Context(), "../other"); !errors.Is(err, invitationclient.ErrInvalidRequest) {
		t.Error("invalid invitation ID accepted")
	}
	if _, err := client.Release(t.Context(), "", "attempt"); !errors.Is(err, invitationclient.ErrInvalidRequest) {
		t.Error("empty invitation ID accepted")
	}
}

func TestInvitationClientRejectsRedirectsAndPrivateErrors(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case collection:
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		case collection + "/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case collection + "/" + testID:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "management.invitation_conflict", "message": testCredential, "request_id": "request-1"})
		default:
			t.Error("redirect followed")
		}
	}))
	defer server.Close()
	transport := server.Client()
	transport.CheckRedirect = func(*http.Request, []*http.Request) error {
		t.Error("called the supplied redirect policy")
		return nil
	}
	client := newClient(t, optionsFor(server.URL, transport))
	_, err := client.Register(t.Context(), "key", testEmail)
	if err == nil || strings.Contains(err.Error(), testCredential) {
		t.Fatal("redirect unexpectedly accepted or credential exposed")
	}
	if _, err := client.Status(t.Context(), "moved"); !errors.Is(err, invitationclient.ErrInvalidResponse) {
		t.Fatal("read redirect unexpectedly accepted")
	}
	_, err = client.Status(t.Context(), testID)
	var apiError *invitationclient.APIError
	if !errors.As(err, &apiError) || apiError.Code != "management.invitation_conflict" || apiError.StatusCode != 409 || strings.Contains(err.Error(), testCredential) {
		t.Fatal("management error lost its status or exposed response content")
	}
	if calls.Load() != 3 || transport.CheckRedirect == nil {
		t.Fatal("unexpected retries or supplied transport changed")
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (send roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return send(req)
}

func TestInvitationClientTransportErrors(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, fmt.Errorf("server error %s", testCredential)} {
		calls := 0
		client := newClient(t, optionsFor("https://tauth.example.com", &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.GetBody != nil {
				t.Error("the transport could automatically replay a mutation")
			}
			return nil, cause
		})}))
		_, err := client.Release(t.Context(), testID, "attempt-1")
		if calls != 1 || err == nil || strings.Contains(err.Error(), testCredential) {
			t.Fatal("transport error retried or exposed credential")
		}
		if (cause == context.Canceled || cause == context.DeadlineExceeded) && !errors.Is(err, cause) {
			t.Error("lost cancellation or deadline")
		}
	}
}

func TestInvitationClientInvalidResponse(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"corrupt JSON", `{"id":"` + testCredential, 200},
		{"oversized body", registered + strings.Repeat(" ", 65536), 200},
		{"multiple values", registered + "{}", 200},
		{"mismatched invitation", strings.Replace(registered, testID, "other", 1), 200},
		{"missing policy", strings.Replace(registered, `"enabled":true,`, "", 1), 200},
		{"missing expiry flag", strings.Replace(registered, `,"expired":false`, "", 1), 200},
		{"unexpected status", registered, 201},
		{"unsupported delivery", strings.Replace(registered, "registered", "done", 1), 200},
		{"attempt on registration", strings.Replace(registered, `"enabled"`, `"delivery_attempt_id":"attempt-1","enabled"`, 1), 200},
		{"missing attempt", strings.Replace(registered, "registered", "sent", 1), 200},
		{"unexpected secret", strings.Replace(registered, `"enabled"`, `"token":"`+testCredential+`","enabled"`, 1), 200},
		{"malformed error", `{"code":"management.` + testCredential + `"}`, 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := optionsFor("https://tauth.example.com", &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})})
			if _, err := newClient(t, options).Status(t.Context(), testID); !errors.Is(err, invitationclient.ErrInvalidResponse) || strings.Contains(err.Error(), testCredential) {
				t.Errorf("expected a safe response error, got %v", err)
			}
		})
	}
}

func TestInvitationClientBindsWriteResponses(t *testing.T) {
	client := newClient(t, optionsFor("https://tauth.example.com", &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		body := strings.Replace(registered, `"registered"`, `"queued","delivery_attempt_id":"wrong"`, 1)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}))
	if _, err := client.Register(t.Context(), "operation", "other@example.com"); !errors.Is(err, invitationclient.ErrInvalidResponse) {
		t.Fatal("accepted a different mailbox")
	}
	if _, err := client.Release(t.Context(), testID, "attempt"); !errors.Is(err, invitationclient.ErrInvalidResponse) {
		t.Fatal("accepted a different delivery attempt")
	}
}

func TestInvitationClientReadFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "2000")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, registered)
	}))
	defer server.Close()
	_, err := newClient(t, optionsFor(server.URL, nil)).Status(t.Context(), testID)
	if !errors.Is(err, invitationclient.ErrTransport) {
		t.Fatal("accepted an interrupted read")
	}
}
