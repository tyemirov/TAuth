package authkit

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

const (
	// ConsoleAppleAuthorizationsPath starts an account-bound Apple redirect.
	ConsoleAppleAuthorizationsPath = accountProfilePath + "/apple/authorizations"
	// ConsoleAppleLinksPath completes an explicitly authorized Apple link.
	ConsoleAppleLinksPath       = accountProfilePath + "/apple/links"
	consoleAppleReturnPath      = "/app/"
	consoleAppleLinkCookie      = "tauth_console_apple_link_"
	consoleAppleLinkBinding     = "tauth.console.apple_link"
	consoleAppleLinkCookieLimit = 3500
	consoleAppleReturnPurpose   = "apple_return"
	consoleAppleReturnStatus    = "apple_status"
	consoleAppleReturnLinkID    = "apple_link_id"
	consoleAppleSuccess         = "success"
	consoleAppleCancelled       = "cancelled"
	consoleAppleFailed          = "failed"
)

type consoleApplePurpose string

const (
	consoleAppleLink         consoleApplePurpose = "link"
	consoleAppleConfirmation consoleApplePurpose = "confirmation"
)

type consoleAppleAuthorization struct {
	Purpose     consoleApplePurpose
	Subject     string
	ChallengeID string
	ReturnTo    *url.URL
	LinkID      string
}

func (authorization consoleAppleAuthorization) valid() bool {
	if authorization.Subject == "" {
		return false
	}
	switch authorization.Purpose {
	case consoleAppleLink:
		return authorization.ChallengeID == ""
	case consoleAppleConfirmation:
		return validConsoleChallengeID(authorization.ChallengeID)
	default:
		return false
	}
}

type consoleAppleAuthorizationInput struct {
	Purpose            consoleApplePurpose `json:"purpose"`
	ReauthenticationID string              `json:"reauthentication_id"`
	ReturnTo           string              `json:"return_to"`
}

type consoleAppleLinkProof struct {
	Subject     string     `json:"subject"`
	Nonce       string     `json:"nonce"`
	ExpiresUnix int64      `json:"expires_unix"`
	TeamID      string     `json:"team_id"`
	Grant       appleGrant `json:"grant"`
}

type consoleAppleLinkInput struct {
	LinkID string `json:"link_id"`
}

func validateConsoleAppleReturnTo(config ServerConfig, returnTo string) (*url.URL, error) {
	if config.TenantID != tenants.ConsoleTenantID || len(config.TenantOrigins) != 1 || len(returnTo) > 1024 {
		return nil, errAppleOAuthReturnTo
	}
	target, err := url.Parse(returnTo)
	if err != nil || target.User != nil || target.EscapedPath() != consoleAppleReturnPath || target.RawQuery != "" || target.ForceQuery {
		return nil, errAppleOAuthReturnTo
	}
	if target.Scheme+"://"+target.Host != config.TenantOrigins[0] {
		return nil, errAppleOAuthReturnTo
	}
	return target, nil
}

func redirectConsoleApple(ctx *gin.Context, authorization consoleAppleAuthorization, status string) {
	target := *authorization.ReturnTo
	query := url.Values{consoleAppleReturnPurpose: {string(authorization.Purpose)}, consoleAppleReturnStatus: {status}}
	if authorization.LinkID != "" {
		query.Set(consoleAppleReturnLinkID, authorization.LinkID)
	}
	target.RawQuery = query.Encode()
	ctx.Header("Cache-Control", "no-store")
	ctx.Redirect(http.StatusSeeOther, target.String())
}

func (actions consoleProviderActions) authorizeApple(ctx *gin.Context) {
	config, account, ok := actions.currentAccount(ctx)
	if !ok {
		return
	}
	if !config.AppleOAuth.signInEnabled() {
		ctx.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorAppleLoginNotConfigured})
		return
	}
	var input consoleAppleAuthorizationInput
	if !decodeAuthJSON(ctx.Request.Body, &input) {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	returnTo, err := validateConsoleAppleReturnTo(config, input.ReturnTo)
	if err != nil {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": errorAppleReturnToInvalid})
		return
	}
	authorization := consoleAppleAuthorization{Purpose: input.Purpose, Subject: account.UserID, ChallengeID: input.ReauthenticationID}
	if !authorization.valid() {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_apple_authorization"})
		return
	}
	nonce, err := actions.nonces.Issue(ctx.Request.Context(), config.TenantID)
	if err != nil {
		if errors.Is(err, ErrTransientCapacity) {
			ctx.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": errorTransientCapacity})
			return
		}
		logAuthError("auth.console.apple_authorization.nonce", err)
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	browserSecret, browserHash, err := generateRefreshOpaque()
	if err != nil {
		logAuthError("auth.console.apple_authorization.browser", err)
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	state, err := signAppleOAuthState(actions.clock, config, appleOAuthState{
		TenantID: config.TenantID, Nonce: nonce, ReturnTo: returnTo.String(), BrowserHash: browserHash, Console: authorization,
	})
	if err != nil {
		logAuthError("auth.console.apple_authorization.state", err)
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	target, err := buildAppleAuthorizationRedirect(config.AppleOAuth, state, nonce)
	if err != nil {
		logAuthError("auth.console.apple_authorization.redirect", err)
		ctx.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	lifetime := min(effectiveDuration(config.NonceTTL, consoleProofLifetime), consoleProofLifetime)
	http.SetCookie(ctx.Writer, &http.Cookie{Name: appleBrowserCookie(state), Value: browserSecret, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: int(lifetime.Seconds())})
	ctx.JSON(http.StatusOK, gin.H{"authorization_url": target})
}

func (actions consoleProviderActions) completeAppleAuthorization(ctx *gin.Context, config ServerConfig, authorization consoleAppleAuthorization, identity appleIdentity, token appleTokenResponse) {
	var err error
	switch authorization.Purpose {
	case consoleAppleLink:
		authorization.LinkID, err = actions.stageAppleLink(ctx, config, authorization.Subject, identity, token)
	case consoleAppleConfirmation:
		err = actions.confirmApple(ctx, config, authorization, identity)
	}
	if err != nil {
		logAuthWarning("auth.console.apple_authorization.complete", err)
		redirectConsoleApple(ctx, authorization, consoleAppleFailed)
		return
	}
	redirectConsoleApple(ctx, authorization, consoleAppleSuccess)
}

func (actions consoleProviderActions) confirmApple(ctx *gin.Context, config ServerConfig, authorization consoleAppleAuthorization, identity appleIdentity) error {
	if actions.accounts == nil {
		return ErrConsoleConfirmationInvalid
	}
	providerIdentity := AccountProviderIdentity{Provider: accountProviderApple, Subject: identity.Subject, UserEmail: identity.Email}
	account, found, err := actions.accounts.AuthenticateProviderAccount(ctx.Request.Context(), config.TenantID, providerIdentity)
	if err != nil {
		return err
	}
	if !found || account.UserID != authorization.Subject || account.State != accountStateActive {
		return ErrConsoleConfirmationInvalid
	}
	confirmed := AccountIdentity{Provider: accountProviderApple, ProviderID: identity.Subject}
	return issueConsoleConfirmation(ctx, config, authorization.Subject, authorization.ChallengeID, confirmed, actions.clock.Now())
}

func (actions consoleProviderActions) stageAppleLink(ctx *gin.Context, config ServerConfig, subject string, identity appleIdentity, token appleTokenResponse) (string, error) {
	store, ok := actions.accounts.(*DatabaseUserStore)
	if !ok || store.providerGrantCipher == nil || strings.TrimSpace(token.RefreshToken) == "" {
		return "", ErrConsoleConfirmationInvalid
	}
	normalized, err := normalizeAccountProviderIdentity(AccountProviderIdentity{Provider: accountProviderApple, Subject: identity.Subject, UserEmail: identity.Email})
	if err != nil {
		return "", err
	}
	nonce, err := actions.nonces.Issue(ctx.Request.Context(), config.TenantID)
	if err != nil {
		return "", err
	}
	now := actions.clock.Now().UTC()
	proof := consoleAppleLinkProof{
		Subject: subject, Nonce: nonce, ExpiresUnix: now.Add(consoleProofLifetime).Unix(), TeamID: config.AppleOAuth.TeamID,
		Grant: appleGrant{Subject: normalized.Subject, Audience: identity.Audience, RefreshToken: token.RefreshToken, IssuedUnix: now.Unix()},
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return "", err
	}
	ciphertext, err := store.providerGrantCipher.SealProviderGrant(consoleAppleLinkBinding, encoded)
	if err != nil {
		return "", err
	}
	cookie := base64.RawURLEncoding.EncodeToString(ciphertext)
	if len(cookie) > consoleAppleLinkCookieLimit {
		return "", ErrConsoleConfirmationInvalid
	}
	linkID := hashOpaque(nonce)
	setConsoleProofCookie(ctx, config.SameSiteMode, consoleAppleLinkCookie+linkID, cookie, ConsoleAppleLinksPath, int(consoleProofLifetime.Seconds()))
	return linkID, nil
}

func (actions consoleProviderActions) linkApple(ctx *gin.Context) {
	config, account, ok := actions.currentAccount(ctx)
	if !ok {
		return
	}
	if !config.AppleOAuth.signInEnabled() {
		ctx.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": errorAppleLoginNotConfigured})
		return
	}
	store, ok := actions.accounts.(*DatabaseUserStore)
	if !ok || store.providerGrantCipher == nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	var input consoleAppleLinkInput
	if !decodeAuthJSON(ctx.Request.Body, &input) || !validConsoleLinkID(input.LinkID) {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_apple_link"})
		return
	}
	cookieName := consoleAppleLinkCookie + input.LinkID
	cookie, err := ctx.Request.Cookie(cookieName)
	if err != nil || len(cookie.Value) > consoleAppleLinkCookieLimit {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(cookie.Value)
	if err != nil {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return
	}
	encoded, err := store.providerGrantCipher.OpenProviderGrant(consoleAppleLinkBinding, ciphertext)
	var proof consoleAppleLinkProof
	if err != nil || json.Unmarshal(encoded, &proof) != nil || hashOpaque(proof.Nonce) != input.LinkID || proof.Subject != account.UserID || proof.ExpiresUnix <= actions.clock.Now().Unix() || proof.Grant.Audience != config.AppleOAuth.ClientID || proof.TeamID != config.AppleOAuth.TeamID {
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return
	}
	if err := actions.nonces.Consume(ctx.Request.Context(), config.TenantID, proof.Nonce); err != nil {
		if !errors.Is(err, ErrNonceNotFound) && !errors.Is(err, ErrNonceExpired) {
			logAuthError("auth.console.apple_link.consume", err)
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": consoleConfirmationError})
		return
	}
	setConsoleProofCookie(ctx, config.SameSiteMode, cookieName, "", ConsoleAppleLinksPath, -1)
	if err := store.linkConsoleAppleGrant(ctx.Request.Context(), config.TenantID, account.AccountID, proof.Grant); err != nil {
		writeAccountError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func validConsoleLinkID(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32 && value == base64.RawURLEncoding.EncodeToString(decoded)
}
