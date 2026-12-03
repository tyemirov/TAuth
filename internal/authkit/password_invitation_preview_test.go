package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestPasswordInvitationPreviewPreservesAcceptance(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		preview := store
		ctx := context.WithValue(context.Background(), requestSourceKey{}, "recipient")
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "Recipient@Example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for index := 0; index < 2; index++ {
			email, err := preview.PreviewPasswordInvitation(ctx, "tenant", issued.Token, nil)
			if err != nil || email != issued.Invitation.Email {
				t.Fatalf("preview: %q %v", email, err)
			}
		}
		retained, err := store.GetPasswordInvitation(ctx, "tenant", issued.Invitation.ID)
		if err != nil || !reflect.DeepEqual(retained, issued.Invitation) {
			t.Fatalf("preview changed invitation: %+v %v", retained, err)
		}
		if _, err := store.AuthenticatePassword(ctx, "tenant", issued.Invitation.Email, invitationTestPassword); !errors.Is(err, ErrPasswordCredentialInvalid) {
			t.Fatalf("preview created a credential: %v", err)
		}
		for _, scenario := range []struct {
			tenant  string
			token   string
			allowed map[string]struct{}
		}{
			{"other", issued.Token, nil},
			{"tenant", "invalid", nil},
			{"tenant", issued.Token, map[string]struct{}{}},
		} {
			if email, err := preview.PreviewPasswordInvitation(ctx, scenario.tenant, scenario.token, scenario.allowed); !errors.Is(err, ErrAccountChallengeInvalid) || email != "" {
				t.Fatalf("invalid preview disclosed recipient: %q %v", email, err)
			}
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); err != nil {
			t.Fatalf("acceptance after preview: %v", err)
		}
		if email, err := preview.PreviewPasswordInvitation(ctx, "tenant", issued.Token, nil); !errors.Is(err, ErrAccountChallengeInvalid) || email != "" {
			t.Fatalf("consumed preview: %q %v", email, err)
		}
	})
}

func TestPasswordInvitationPreviewExpiryInvalidationAndAccountConflict(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		preview := store
		ctx := context.Background()
		issue := func(key string) IssuedPasswordInvitation {
			t.Helper()
			issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", key, key+"@example.com", now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return issued
		}
		expired := issue("expired")
		*now = now.Add(time.Hour)
		if email, err := preview.PreviewPasswordInvitation(ctx, "tenant", expired.Token, nil); !errors.Is(err, ErrAccountChallengeInvalid) || email != "" {
			t.Fatalf("expired preview: %q %v", email, err)
		}
		invalidated := issue("invalidated")
		if _, err := store.RecordPasswordInvitationDelivery(ctx, "tenant", invalidated.Invitation.ID, PasswordInvitationDeliveryFailed, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "replacement", invalidated.Invitation.Email, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if email, err := preview.PreviewPasswordInvitation(ctx, "tenant", invalidated.Token, nil); !errors.Is(err, ErrAccountChallengeInvalid) || email != "" {
			t.Fatalf("invalidated preview: %q %v", email, err)
		}
		conflict := issue("conflict")
		if _, err := store.UpsertProviderAccount(ctx, "tenant", AccountProviderIdentity{Provider: accountProviderGoogle, Subject: "new-account", UserEmail: conflict.Invitation.Email}); err != nil {
			t.Fatal(err)
		}
		if email, err := preview.PreviewPasswordInvitation(ctx, "tenant", conflict.Token, nil); !errors.Is(err, ErrAccountChallengeInvalid) || email != "" {
			t.Fatalf("account conflict preview: %q %v", email, err)
		}
	})
}

func TestPasswordInvitationPreviewBudgetIsSeparateFromAcceptance(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		preview := store
		ctx := context.WithValue(context.Background(), requestSourceKey{}, "recipient")
		issued, err := store.IssuePasswordInvitation(ctx, "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for index := 0; index < 30; index++ {
			if _, err := preview.PreviewPasswordInvitation(ctx, "tenant", fmt.Sprintf("invalid-%d", index), nil); !errors.Is(err, ErrAccountChallengeInvalid) {
				t.Fatalf("invalid attempt %d: %v", index, err)
			}
		}
		if _, err := preview.PreviewPasswordInvitation(ctx, "tenant", issued.Token, nil); !errors.Is(err, ErrAuthenticationRateLimited) {
			t.Fatalf("preview source budget: %v", err)
		}
		if _, err := store.CompletePasswordInvitation(ctx, "tenant", issued.Token, invitationTestPassword, nil); err != nil {
			t.Fatalf("preview exhausted acceptance budget: %v", err)
		}
		*now = now.Add(time.Minute)
		if _, err := preview.PreviewPasswordInvitation(ctx, "tenant", "invalid", nil); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("budget recovery: %v", err)
		}
	})
}

func TestPasswordInvitationPreviewTenantBudget(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		for index := 0; index < 60; index++ {
			ctx := context.WithValue(context.Background(), requestSourceKey{}, fmt.Sprintf("source-%d", index))
			if _, err := store.PreviewPasswordInvitation(ctx, "tenant", "invalid", nil); !errors.Is(err, ErrAccountChallengeInvalid) {
				t.Fatalf("tenant attempt %d: %v", index, err)
			}
		}
		ctx := context.WithValue(context.Background(), requestSourceKey{}, "fresh-source")
		if _, err := store.PreviewPasswordInvitation(ctx, "tenant", "invalid", nil); !errors.Is(err, ErrAuthenticationRateLimited) {
			t.Fatalf("tenant limit: %v", err)
		}
		if _, err := store.PreviewPasswordInvitation(ctx, "other", "invalid", nil); !errors.Is(err, ErrAccountChallengeInvalid) {
			t.Fatalf("tenant isolation: %v", err)
		}
	})
}

func TestPasswordInvitationPreviewTransportNoStore(t *testing.T) {
	config := newTestServerConfig()
	config.AllowInsecureHTTP = false
	router := gin.New()
	MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, NewMemoryPasswordCredentialStore(), newTestPasswordResetDispatcher(t), nil, nil)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	response, err := server.Client().Post(server.URL+passwordInvitationPreviewsPath, "application/json", strings.NewReader(`{"token":"invalid"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
		t.Fatalf("transport preview: %d %v", response.StatusCode, response.Header)
	}
}

func TestHTTPPasswordInvitationAcceptsExactPassword(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		config := newTestServerConfig()
		config.TenantID = "tenant"
		config.PasswordAuthEnabled = true
		config.PasswordInvitationURL = "https://app.example/invitation"
		router := gin.New()
		MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), newTestUserStore(), NewMemoryRefreshTokenStore(), nil, store, newTestPasswordResetDispatcher(t), nil, nil)
		server := httptest.NewTLSServer(router)
		t.Cleanup(server.Close)

		for _, scenario := range []struct{ name, password string }{
			{"short", "x"},
			{"spaces", "  \t "},
			{"unicode", " e\u0301界 "},
			{"long", strings.Repeat("界", 30) + "b"},
		} {
			t.Run(scenario.name, func(t *testing.T) {
				email := scenario.name + "@example.com"
				issued, err := store.IssuePasswordInvitation(context.Background(), config.TenantID, "owner", scenario.name, email, now.Add(time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				accepted := oneTimePost(t, server, "/auth/password/invitation-acceptances", fmt.Sprintf(`{"token":%q,"password":%q}`, issued.Token, scenario.password))
				if accepted.StatusCode != http.StatusOK || len(accepted.Cookies()) == 0 {
					t.Fatalf("invite acceptance status=%d", accepted.StatusCode)
				}
				loggedIn := oneTimePost(t, server, "/auth/password/login", fmt.Sprintf(`{"email":%q,"password":%q}`, email, scenario.password))
				if loggedIn.StatusCode != http.StatusOK || len(loggedIn.Cookies()) == 0 {
					t.Fatalf("exact password login status=%d", loggedIn.StatusCode)
				}
			})
		}
	})
}

func TestPasswordInvitationPreviewHTTP(t *testing.T) {
	invitationStoreCases(t, func(t *testing.T, store invitationTestStore, now *time.Time) {
		config := newTestServerConfig()
		config.TenantID = "tenant"
		config.PasswordAuthEnabled = true
		config.PasswordInvitationURL = "https://app.example/invitation"
		registry := NewSingleTenantRegistry(config)
		router := gin.New()
		MountAuthRoutesWithPassword(router, registry, newTestUserStore(), NewMemoryRefreshTokenStore(), nil, store, newTestPasswordResetDispatcher(t), nil, nil)
		server := httptest.NewTLSServer(router)
		t.Cleanup(server.Close)
		post := func(path, body string) (*http.Response, map[string]any) {
			t.Helper()
			response, err := server.Client().Post(server.URL+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			var payload map[string]any
			if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
				t.Fatalf("decode %d: %v", response.StatusCode, err)
			}
			return response, payload
		}
		issued, err := store.IssuePasswordInvitation(context.Background(), "tenant", "owner", "request", "recipient@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"token":%q}`, issued.Token)
		for index := 0; index < 2; index++ {
			response, payload := post("/auth/password/invitation-previews", body)
			if response.StatusCode != http.StatusOK || !reflect.DeepEqual(payload, map[string]any{"email": issued.Invitation.Email}) || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("preview HTTP: %d %v %v", response.StatusCode, payload, response.Header)
			}
		}
		assertInvalid := func(body string) {
			t.Helper()
			response, payload := post("/auth/password/invitation-previews", body)
			if response.StatusCode != http.StatusUnauthorized || !reflect.DeepEqual(payload, map[string]any{"error": "invalid_challenge"}) || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("invalid HTTP: %d %v %v", response.StatusCode, payload, response.Header)
			}
		}
		assertInvalid(`{"token":"invalid"}`)
		other, err := store.IssuePasswordInvitation(context.Background(), "other", "owner", "request", "other@example.com", now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		assertInvalid(fmt.Sprintf(`{"token":%q}`, other.Token))
		expired, err := store.IssuePasswordInvitation(context.Background(), "tenant", "owner", "expired", "expired@example.com", now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Minute)
		assertInvalid(fmt.Sprintf(`{"token":%q}`, expired.Token))
		restricted := config
		restricted.AllowedUsers = map[string]struct{}{}
		registry.configs["tenant"] = restricted
		assertInvalid(body)
		registry.configs["tenant"] = config
		response, payload := post("/auth/password/invitation-previews", fmt.Sprintf(`{"token":%q,"email":"changed@example.com"}`, issued.Token))
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("extra request field: %d %v", response.StatusCode, payload)
		}
		response, payload = post("/auth/password/invitation-acceptances", fmt.Sprintf(`{"token":%q,"password":%q} {}`, issued.Token, invitationTestPassword))
		if response.StatusCode != http.StatusBadRequest || payload["error"] != "invalid_json" || len(response.Cookies()) != 0 {
			t.Fatalf("acceptance with trailing JSON: %d %v", response.StatusCode, payload)
		}
		response, payload = post("/auth/password/invitation-acceptances", fmt.Sprintf(`{"token":%q,"password":%q}`, issued.Token, invitationTestPassword))
		if response.StatusCode != http.StatusOK || len(response.Cookies()) != 2 {
			t.Fatalf("acceptance after HTTP previews: %d %v %v", response.StatusCode, payload, response.Cookies())
		}
		assertInvalid(body)
		for index := 0; index < 30; index++ {
			response, _ := post(passwordInvitationPreviewsPath, `{"token":"invalid"}`)
			if response.StatusCode == http.StatusTooManyRequests {
				break
			}
		}
		response, payload = post(passwordInvitationPreviewsPath, body)
		if response.StatusCode != http.StatusTooManyRequests || response.Header.Get("Retry-After") != "60" || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatalf("preview budget HTTP: %d %v %v", response.StatusCode, payload, response.Header)
		}
		config.PasswordAuthEnabled = false
		registry.configs["tenant"] = config
		response, payload = post("/auth/password/invitation-previews", body)
		if response.StatusCode != http.StatusNotFound || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("disabled preview: %d %v", response.StatusCode, payload)
		}
	})
}
