package oauthserver

import (
	"context"
	"errors"
	"github.com/tyemirov/tauth/internal/authkit"
	"testing"
)

func TestOAuthStoreContract(t *testing.T) {
	constructors := map[string]func(*testing.T) Store{
		"memory": func(testingHandle *testing.T) Store { return NewMemoryStore() },
		"sqlite": func(testingHandle *testing.T) Store {
			databaseURL := migratedSQLiteURL(testingHandle)
			accounts, err := authkit.NewDatabaseUserStore(context.Background(), databaseURL)
			if err != nil {
				testingHandle.Fatal(err)
			}
			store, storeErr := NewDatabaseStore(context.Background(), databaseURL)
			if storeErr != nil {
				testingHandle.Fatalf("open database store: %v", storeErr)
			}
			for _, binding := range [][2]string{{"tenant-a", "user-a"}, {"tenant-a", "user-b"}, {"tenant-b", "user-a"}} {
				profile, err := accounts.UpsertProviderAccount(context.Background(), binding[0], authkit.AccountProviderIdentity{Provider: "google", Subject: binding[1], UserEmail: "fixture@example.com"})
				if err != nil {
					testingHandle.Fatal(err)
				}
				if err = store.db.Exec("UPDATE accounts SET user_id = ? WHERE tenant_id = ? AND account_id = ?", binding[1], binding[0], profile.AccountID).Error; err != nil {
					testingHandle.Fatal(err)
				}
			}
			return store
		},
	}
	for name, constructor := range constructors {
		t.Run(name, func(t *testing.T) {
			assertOAuthStoreContract(t, constructor(t))
			t.Run("user revocation", func(t *testing.T) { assertOAuthUserRevocation(t, constructor(t)) })
		})
	}
}

func assertOAuthStoreContract(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	pending := AuthorizationRequest{TenantID: "tenant-a", ClientID: "client-a", ExpiresAtUnix: 200}
	requestToken, requestErr := store.CreateAuthorizationRequest(ctx, pending)
	if requestErr != nil {
		t.Fatalf("create request: %v", requestErr)
	}
	if _, getErr := store.GetAuthorizationRequest(ctx, requestToken, 100); getErr != nil {
		t.Fatalf("get request: %v", getErr)
	}
	if _, expiryErr := store.GetAuthorizationRequest(ctx, requestToken, 200); !errors.Is(expiryErr, ErrAuthorizationRequestInvalid) {
		t.Fatalf("expected request expiry, got %v", expiryErr)
	}
	consumableToken, consumableErr := store.CreateAuthorizationRequest(ctx, AuthorizationRequest{TenantID: "tenant-a", ClientID: "client-a", ExpiresAtUnix: 300})
	if consumableErr != nil {
		t.Fatalf("create consumable request: %v", consumableErr)
	}
	consumedRequest, consumeErr := store.ConsumeAuthorizationRequest(ctx, consumableToken, 200)
	if consumeErr != nil || consumedRequest.TenantID != "tenant-a" || consumedRequest.ClientID != "client-a" {
		t.Fatalf("consume request: request=%#v err=%v", consumedRequest, consumeErr)
	}
	if _, replayErr := store.ConsumeAuthorizationRequest(ctx, consumableToken, 201); !errors.Is(replayErr, ErrAuthorizationRequestInvalid) {
		t.Fatalf("expected request replay rejection, got %v", replayErr)
	}

	consent, consentErr := store.SaveConsent(ctx, Consent{
		ConsentKey:    ConsentKey{TenantID: "tenant-a", UserID: "user-a", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
		CreatedAtUnix: 100, ExpiresAtUnix: 1000,
	})
	if consentErr != nil {
		t.Fatalf("save consent: %v", consentErr)
	}
	if found, exists, findErr := store.FindConsent(ctx, consent.ConsentKey, 200); findErr != nil || !exists || found.ID != consent.ID {
		t.Fatalf("find consent: exists=%v err=%v", exists, findErr)
	}
	for _, isolatedKey := range []ConsentKey{
		{TenantID: "tenant-b", UserID: "user-a", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
		{TenantID: "tenant-a", UserID: "user-b", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
	} {
		if isolated, exists, findErr := store.FindConsent(ctx, isolatedKey, 200); findErr != nil || exists || isolated.ID != "" {
			t.Fatalf("expected tenant and user consent isolation: exists=%v err=%v", exists, findErr)
		}
	}

	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	grant := AuthorizationGrant{
		ConsentID: consent.ID, TenantID: "tenant-a", UserID: "user-a", ClientID: "client-a",
		RedirectURI: "https://client.example/callback", Resource: "https://resource.example",
		Scope: "resource:use", CodeChallenge: pkceChallenge(verifier), ExpiresAtUnix: 500,
	}
	code, codeErr := store.IssueAuthorizationCode(ctx, grant, 0)
	if codeErr != nil {
		t.Fatalf("issue code: %v", codeErr)
	}
	if _, _, wrongErr := store.RedeemAuthorizationCode(ctx, code, CodeExchange{
		TenantID: grant.TenantID, ClientID: "client-b", Resource: grant.Resource, CodeVerifier: verifier, NowUnix: 200, RefreshExpiresAtUnix: 900,
	}, allowAccount); !errors.Is(wrongErr, ErrAuthorizationCodeInvalid) {
		t.Fatalf("expected cross-client rejection, got %v", wrongErr)
	}
	if _, _, wrongResourceErr := store.RedeemAuthorizationCode(ctx, code, CodeExchange{
		TenantID: grant.TenantID, ClientID: grant.ClientID, Resource: "https://other.example", CodeVerifier: verifier, NowUnix: 200, RefreshExpiresAtUnix: 900,
	}, allowAccount); !errors.Is(wrongResourceErr, ErrAuthorizationCodeInvalid) {
		t.Fatalf("expected cross-resource rejection, got %v", wrongResourceErr)
	}
	if _, _, wrongTenantErr := store.RedeemAuthorizationCode(ctx, code, CodeExchange{
		TenantID: "tenant-b", ClientID: grant.ClientID, Resource: grant.Resource, CodeVerifier: verifier, NowUnix: 200, RefreshExpiresAtUnix: 900,
	}, allowAccount); !errors.Is(wrongTenantErr, ErrAuthorizationCodeInvalid) {
		t.Fatalf("expected cross-tenant rejection, got %v", wrongTenantErr)
	}
	exchanged, _, exchangeErr := store.RedeemAuthorizationCode(ctx, code, CodeExchange{
		TenantID: grant.TenantID, ClientID: grant.ClientID, Resource: grant.Resource, CodeVerifier: verifier, NowUnix: 200, RefreshExpiresAtUnix: 900,
	}, allowAccount)
	if exchangeErr != nil || exchanged.TenantID != grant.TenantID || exchanged.UserID != grant.UserID {
		t.Fatalf("redeem code: %v", exchangeErr)
	}
	if _, _, replayErr := store.RedeemAuthorizationCode(ctx, code, CodeExchange{
		TenantID: grant.TenantID, ClientID: grant.ClientID, Resource: grant.Resource, CodeVerifier: verifier, NowUnix: 201, RefreshExpiresAtUnix: 1000,
	}, allowAccount); !errors.Is(replayErr, ErrAuthorizationCodeInvalid) {
		t.Fatalf("expected code replay rejection, got %v", replayErr)
	}
	expiringCode, expiringCodeErr := store.IssueAuthorizationCode(ctx, grant, 0)
	if expiringCodeErr != nil {
		t.Fatalf("issue expiring code: %v", expiringCodeErr)
	}
	if _, _, expiryErr := store.RedeemAuthorizationCode(ctx, expiringCode, CodeExchange{
		TenantID: grant.TenantID, ClientID: grant.ClientID, Resource: grant.Resource, CodeVerifier: verifier, NowUnix: grant.ExpiresAtUnix, RefreshExpiresAtUnix: 1000,
	}, allowAccount); !errors.Is(expiryErr, ErrAuthorizationCodeInvalid) {
		t.Fatalf("expected code expiry, got %v", expiryErr)
	}

	refreshGrant := RefreshGrant{
		ConsentID: consent.ID, TenantID: grant.TenantID, UserID: grant.UserID,
		ClientID: grant.ClientID, Resource: grant.Resource, Scope: grant.Scope, ExpiresAtUnix: 900,
	}
	refreshToken, refreshErr := store.IssueRefreshToken(ctx, refreshGrant, 0)
	if refreshErr != nil {
		t.Fatalf("issue refresh: %v", refreshErr)
	}
	if _, _, crossClientErr := store.RotateRefreshToken(ctx, grant.TenantID, refreshToken, "client-b", grant.Resource, "", 300, allowAccount); !errors.Is(crossClientErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected refresh cross-client rejection, got %v", crossClientErr)
	}
	if _, _, crossResourceErr := store.RotateRefreshToken(ctx, grant.TenantID, refreshToken, grant.ClientID, "https://other.example", "", 300, allowAccount); !errors.Is(crossResourceErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected refresh cross-resource rejection, got %v", crossResourceErr)
	}
	if _, _, scopeErr := store.RotateRefreshToken(ctx, grant.TenantID, refreshToken, grant.ClientID, grant.Resource, "other:scope", 300, allowAccount); !errors.Is(scopeErr, ErrRefreshTokenScope) {
		t.Fatalf("expected refresh scope rejection, got %v", scopeErr)
	}
	if _, _, crossTenantErr := store.RotateRefreshToken(ctx, "tenant-b", refreshToken, grant.ClientID, grant.Resource, "", 300, allowAccount); !errors.Is(crossTenantErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected refresh cross-tenant rejection, got %v", crossTenantErr)
	}
	if revokeErr := store.RevokeRefreshToken(ctx, "tenant-b", refreshToken, grant.ClientID, 300); revokeErr != nil {
		t.Fatalf("revoke at another tenant: %v", revokeErr)
	}
	rotatedGrant, rotatedToken, rotateErr := store.RotateRefreshToken(ctx, grant.TenantID, refreshToken, grant.ClientID, grant.Resource, grant.Scope, 300, allowAccount)
	if rotateErr != nil || rotatedGrant.TenantID != grant.TenantID || rotatedGrant.UserID != grant.UserID || rotatedToken == refreshToken {
		t.Fatalf("rotate refresh: %v", rotateErr)
	}
	if _, _, foreignReuseErr := store.RotateRefreshToken(ctx, "tenant-b", refreshToken, grant.ClientID, grant.Resource, "", 301, allowAccount); !errors.Is(foreignReuseErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected used refresh cross-tenant rejection, got %v", foreignReuseErr)
	}
	if _, exists, findErr := store.FindConsent(ctx, consent.ConsentKey, 301); findErr != nil || !exists {
		t.Fatalf("another tenant ended the consent: exists=%v err=%v", exists, findErr)
	}
	if _, _, reuseErr := store.RotateRefreshToken(ctx, grant.TenantID, refreshToken, grant.ClientID, grant.Resource, "", 301, allowAccount); !errors.Is(reuseErr, ErrRefreshTokenReuse) {
		t.Fatalf("expected refresh reuse, got %v", reuseErr)
	}
	if _, _, familyErr := store.RotateRefreshToken(ctx, grant.TenantID, rotatedToken, grant.ClientID, grant.Resource, "", 302, allowAccount); !errors.Is(familyErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected family revocation, got %v", familyErr)
	}
	if activeConsent, exists, findErr := store.FindConsent(ctx, consent.ConsentKey, 302); findErr != nil || exists || activeConsent.ID != "" {
		t.Fatalf("expected revoked consent, exists=%v err=%v", exists, findErr)
	}
	expiringRefresh, expiringRefreshErr := store.IssueRefreshToken(ctx, RefreshGrant{
		ConsentID: consent.ID, TenantID: grant.TenantID, UserID: grant.UserID,
		ClientID: grant.ClientID, Resource: grant.Resource, Scope: grant.Scope, ExpiresAtUnix: 400,
	}, 0)
	if expiringRefreshErr != nil {
		t.Fatalf("issue expiring refresh token: %v", expiringRefreshErr)
	}
	if _, _, expiryErr := store.RotateRefreshToken(ctx, grant.TenantID, expiringRefresh, grant.ClientID, grant.Resource, "", 400, allowAccount); !errors.Is(expiryErr, ErrRefreshTokenInvalid) {
		t.Fatalf("expected refresh expiry, got %v", expiryErr)
	}
}

func assertOAuthUserRevocation(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	type issuedGrant struct {
		key           ConsentKey
		code          string
		refreshTokens []string
	}
	var issued []issuedGrant
	for _, key := range []ConsentKey{
		{TenantID: "tenant-a", UserID: "user-a", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
		{TenantID: "tenant-a", UserID: "user-a", ClientID: "client-b", Resource: "https://other.example", Scope: "other:use"},
		{TenantID: "tenant-b", UserID: "user-a", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
		{TenantID: "tenant-a", UserID: "user-b", ClientID: "client-a", Resource: "https://resource.example", Scope: "resource:use"},
	} {
		consent, err := store.SaveConsent(ctx, Consent{ConsentKey: key, CreatedAtUnix: 100, ExpiresAtUnix: 1000})
		if err != nil {
			t.Fatal(err)
		}
		code, err := store.IssueAuthorizationCode(ctx, AuthorizationGrant{
			ConsentID: consent.ID, TenantID: key.TenantID, UserID: key.UserID, ClientID: key.ClientID,
			Resource: key.Resource, Scope: key.Scope, CodeChallenge: pkceChallenge(verifier), ExpiresAtUnix: 1000,
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		grant := issuedGrant{key: key, code: code}
		for family := 0; family < 2; family++ {
			refresh, err := store.IssueRefreshToken(ctx, RefreshGrant{
				ConsentID: consent.ID, TenantID: key.TenantID, UserID: key.UserID, ClientID: key.ClientID,
				Resource: key.Resource, Scope: key.Scope, ExpiresAtUnix: 1000,
			}, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, rotated, err := store.RotateRefreshToken(ctx, key.TenantID, refresh, key.ClientID, key.Resource, key.Scope, 150, allowAccount)
			if err != nil {
				t.Fatal(err)
			}
			grant.refreshTokens = append(grant.refreshTokens, rotated)
		}
		issued = append(issued, grant)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.RevokeUser(ctx, "tenant-a", "user-a", 200); err != nil {
			t.Fatal(err)
		}
	}
	for _, grant := range issued {
		revoked := grant.key.TenantID == "tenant-a" && grant.key.UserID == "user-a"
		if _, exists, err := store.FindConsent(ctx, grant.key, 201); err != nil || exists == revoked {
			t.Fatalf("consent revocation isolation: revoked=%v exists=%v error=%v", revoked, exists, err)
		}
		_, _, err := store.RedeemAuthorizationCode(ctx, grant.code, CodeExchange{
			TenantID: grant.key.TenantID, ClientID: grant.key.ClientID, Resource: grant.key.Resource, CodeVerifier: verifier, NowUnix: 201, RefreshExpiresAtUnix: 1000,
		}, allowAccount)
		if revoked && !errors.Is(err, ErrAuthorizationCodeInvalid) || !revoked && err != nil {
			t.Fatalf("code revocation isolation: %v", err)
		}
		for _, refresh := range grant.refreshTokens {
			_, _, err := store.RotateRefreshToken(ctx, grant.key.TenantID, refresh, grant.key.ClientID, grant.key.Resource, grant.key.Scope, 201, allowAccount)
			if revoked && !errors.Is(err, ErrRefreshTokenInvalid) || !revoked && err != nil {
				t.Fatalf("refresh revocation isolation: %v", err)
			}
		}
	}
}

func allowAccount(context.Context, string, string) error { return nil }
