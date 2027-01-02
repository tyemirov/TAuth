package authkit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
	"google.golang.org/api/idtoken"
)

func TestConsoleLinkAuthorizationBindsOwnerMethodAndTarget(t *testing.T) {
	const origin = "https://console.example.com"
	const linkedGoogle = "linked-google-subject"
	const ownerEmail = "owner@example.com"
	const password = "a linked console passphrase"
	const passwordStartPath = "/auth/account/password/link/start"
	const passwordVerifyPath = "/auth/account/password/link/verify"
	const googleLinkPath = "/auth/account/google/link"
	now := time.Now().UTC()
	clock := &controllableClock{current: now}
	ProvideClock(clock)
	t.Cleanup(func() { ProvideClock(nil) })
	config := newTestServerConfig()
	config.TenantID = tenants.ConsoleTenantID
	config.TenantOrigins = []string{origin}
	config.NonceTTL = 20 * time.Minute
	config.AccountManagementEnabled = true
	config.PasswordAuthEnabled = true
	config.EmailDeliveryEnabled = true
	config.PasswordLinkURL = origin + "/app/link/"
	ctx := context.Background()
	databaseURL := sqliteDatabaseURL(t)
	accounts, err := NewDatabaseUserStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	nonces, err := NewDatabaseNonceStore(ctx, databaseURL, config.NonceTTL)
	if err != nil {
		t.Fatal(err)
	}
	newOwner := func(subject, email string) (AccountProfile, *http.Cookie) {
		t.Helper()
		account, err := accounts.UpsertGoogleAccount(ctx, config.TenantID, GoogleAccountIdentity{Subject: subject, UserEmail: email})
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := MintAppJWT(clock, config.TenantID, account.UserID, email, "", "", nil, config.AppJWTIssuer, config.AppJWTSigningKey, config.NonceTTL)
		if err != nil {
			t.Fatal(err)
		}
		return account, &http.Cookie{Name: config.SessionCookieName, Value: token}
	}
	owner, session := newOwner(linkedGoogle, ownerEmail)
	_, otherSession := newOwner("other-google-subject", "other@example.com")
	passwordLink, err := accounts.CreatePasswordLink(ctx, config.TenantID, owner.AccountID, AccountPasswordRequest{UserEmail: ownerEmail, Password: password}, now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.VerifyPasswordLink(ctx, config.TenantID, owner.AccountID, passwordLink.Token); err != nil {
		t.Fatal(err)
	}
	validator := &fakeGoogleValidator{results: make(map[string]validatorResult)}
	ProvideGoogleTokenValidator(validator)
	t.Cleanup(func() { ProvideGoogleTokenValidator(nil) })
	delivery := &recordingEmailChallengeSender{}
	router := gin.New()
	MountAuthRoutesWithPassword(router, NewSingleTenantRegistry(config), accounts, NewMemoryRefreshTokenStore(), nonces, accounts, newTestPasswordResetDispatcher(t), delivery, nil)
	post := func(path, requestOrigin, csrf string, body map[string]string, status int, cookies ...*http.Cookie) []*http.Cookie {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, origin+path, bytes.NewReader(encoded))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", requestOrigin)
		if csrf != "" {
			request.Header.Set(ConsoleCSRFHeader, csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		result := httptest.NewRecorder()
		router.ServeHTTP(result, request)
		if result.Code != status {
			t.Fatalf("%s returned %d, want %d: %s", path, result.Code, status, result.Body)
		}
		return result.Result().Cookies()
	}
	newPassword := map[string]string{"email": "new@example.com", "password": "a different new console passphrase"}
	post(passwordStartPath, origin, "", newPassword, http.StatusForbidden, session)
	approvePassword := map[string]string{"provider": "password", "method": "password", "email": ownerEmail, "password": password}
	post(ConsoleLinkAuthorizationsPath, origin, "", approvePassword, http.StatusForbidden, session)
	post(ConsoleLinkAuthorizationsPath, origin, "1", approvePassword, http.StatusUnauthorized, otherSession)
	proofCookies := post(ConsoleLinkAuthorizationsPath, origin, "1", approvePassword, http.StatusNoContent, session)
	if len(proofCookies) != 1 {
		t.Fatalf("want one authorization cookie, got %d", len(proofCookies))
	}
	proof := proofCookies[0]
	if !proof.HttpOnly || !proof.Secure || proof.Domain != "" || proof.Path != accountProfilePath || proof.SameSite != config.SameSiteMode {
		t.Fatal("link authorization cookie must be secure, host-only and scoped to account routes")
	}
	post(passwordStartPath, "https://other.example.com", "", newPassword, http.StatusForbidden, session, proof)
	post(passwordStartPath, origin, "", newPassword, http.StatusForbidden, otherSession, proof)
	wrongTarget := *proof
	wrongTarget.Name = consoleLinkCookiePrefix + accountProviderGoogle
	post(googleLinkPath, origin, "", map[string]string{"google_id_token": "unused", "nonce_token": "unused"}, http.StatusForbidden, session, &wrongTarget)
	post(passwordStartPath, origin, "", newPassword, http.StatusAccepted, session, proof)
	post(passwordStartPath, origin, "", newPassword, http.StatusForbidden, session, proof)
	requests := delivery.Snapshot()
	if len(requests) != 1 {
		t.Fatalf("want one authorized password link email, got %d", len(requests))
	}
	verificationToken := challengeTokenFromDeliveryURL(t, requests[0], EmailChallengeKindPasswordLink)
	post(passwordVerifyPath, origin, "", map[string]string{"token": verificationToken}, http.StatusOK, session)
	legacy, err := accounts.CreatePasswordLink(ctx, config.TenantID, owner.AccountID, AccountPasswordRequest{UserEmail: "waiting@example.com", Password: password}, now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.db.Model(&databaseAccountChallengeRecord{}).Where(&databaseAccountChallengeRecord{TenantID: config.TenantID, TokenHash: hashOpaque(legacy.Token)}).
		Update("challenge_kind", accountChallengePasswordLink).Error; err != nil {
		t.Fatal(err)
	}
	post(passwordVerifyPath, origin, "", map[string]string{"token": legacy.Token}, http.StatusUnauthorized, session)
	approveGoogle := func(subject string, issuedAt time.Time, status int) []*http.Cookie {
		t.Helper()
		nonce := issueNonceForTest(t, router)
		validator.results[subject] = validatorResult{
			expectedAudience: config.GoogleWebClientID,
			payload: &idtoken.Payload{IssuedAt: issuedAt.Unix(), Claims: map[string]any{
				"iss": googleIssuerHTTPS, "sub": subject, "email": ownerEmail, "email_verified": true, "nonce": nonce,
			}},
		}
		return post(ConsoleLinkAuthorizationsPath, origin, "1", map[string]string{
			"provider": "password", "method": "google", "google_id_token": subject, "nonce_token": nonce,
		}, status, session)
	}
	approveGoogle("unlinked-google-identity", now, http.StatusUnauthorized)
	approveGoogle(linkedGoogle, now.Add(-6*time.Minute), http.StatusUnauthorized)
	googleProof := approveGoogle(linkedGoogle, now, http.StatusNoContent)
	if len(googleProof) != 1 {
		t.Fatalf("want one Google authorization cookie, got %d", len(googleProof))
	}
	clock.Advance(consoleProofLifetime)
	post(passwordStartPath, origin, "", newPassword, http.StatusForbidden, session, googleProof[0])
	googleProof = approveGoogle(linkedGoogle, clock.Now(), http.StatusNoContent)
	if len(googleProof) != 1 {
		t.Fatalf("want a fresh Google authorization cookie, got %d", len(googleProof))
	}
	if _, err := accounts.UnlinkIdentity(ctx, config.TenantID, owner.AccountID, accountProviderGoogle, linkedGoogle); err != nil {
		t.Fatal(err)
	}
	post(passwordStartPath, origin, "", newPassword, http.StatusForbidden, session, googleProof[0])
}
