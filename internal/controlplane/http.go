package controlplane

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/pkg/sessionvalidator"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const OwnerPath = "/api/management/owner-account"
const AccountsPath = "/api/management/accounts"
const CSRFHeader = "X-TAuth-CSRF"

// ConsoleOwnerStore supplies console profiles and verified Google identity evidence.
type ConsoleOwnerStore interface {
	authkit.UserStore
	ConsoleGoogleVerifiedEmails(context.Context, []string) (map[string][]string, error)
}

// Mount registers owner resources with the reserved console session authority.
func Mount(router *gin.Engine, store *Store, config authkit.ServerConfig, sessions *authkit.OAuthBrowserSessions, users ConsoleOwnerStore, origin string, adminEmails []string) error {
	validator, err := sessionvalidator.New(sessionvalidator.Config{SigningKey: config.AppJWTSigningKey, Issuer: config.AppJWTIssuer, CookieName: config.SessionCookieName})
	if err != nil {
		return err
	}
	router.GET("/.well-known/tauth-console", func(ctx *gin.Context) {
		ctx.Header("Cache-Control", "no-store")
		ctx.JSON(http.StatusOK, gin.H{
			"tenant_id": ConsoleTenantID, "google_web_client_id": config.GoogleWebClientID, "console_origin": origin,
			"apple_enabled":           config.AppleOAuth.Enabled && !config.AppleOAuth.SignInDisabled,
			"password_enabled":        config.PasswordAuthEnabled,
			"password_signup_enabled": config.PasswordAuthEnabled && config.PasswordSignupEnabled && config.EmailDeliveryEnabled,
		})
	})
	handler := func(ctx *gin.Context) {
		ctx.Header("Cache-Control", managementCacheControl)
		fail := func(status int, code string) {
			ctx.AbortWithStatusJSON(status, gin.H{"code": code, "message": code, "request_id": newID()})
		}
		if ctx.Request.Header.Get("Origin") != origin {
			fail(403, "management.origin_denied")
			return
		}
		if ctx.Request.Method == http.MethodPut && ctx.GetHeader(CSRFHeader) != "1" {
			fail(403, "management.csrf_required")
			return
		}
		if ctx.Request.Method == http.MethodPut && ctx.Request.ContentLength > 0 {
			mediaType, _, err := mime.ParseMediaType(ctx.GetHeader("Content-Type"))
			if err != nil || mediaType != "application/json" {
				fail(http.StatusUnsupportedMediaType, "management.media_type_unsupported")
				return
			}
		}
		claims, err := validator.ValidateRequest(ctx.Request)
		if err != nil || claims.TenantID != ConsoleTenantID {
			fail(401, "management.console_session_required")
			return
		}
		subject, active, err := sessions.Resolve(ctx.Request, ConsoleTenantID)
		if err != nil {
			fail(500, "management.account_read_failed")
			return
		}
		if !active || subject != claims.Subject {
			fail(401, "management.console_session_required")
			return
		}
		requestContext := ctx.Request.Context()
		verifiedEmails, err := users.ConsoleGoogleVerifiedEmails(requestContext, []string{subject})
		if err != nil {
			fail(500, "management.account_read_failed")
			return
		}
		administrator := consoleAdministrator(verifiedEmails[subject], adminEmails)
		if ctx.Request.URL.Path == AccountsPath {
			if !administrator {
				fail(403, "management.administrator_required")
				return
			}
			limit, cursor, err := pageQuery(ctx)
			if err != nil {
				respondError(ctx, err)
				return
			}
			owners := []Owner{}
			if err := store.db.WithContext(requestContext).
				Where(clause.Gt{Column: "id", Value: cursor}).
				Order(clause.OrderByColumn{Column: clause.Column{Name: "id"}}).
				Limit(limit + 1).Find(&owners).Error; err != nil {
				fail(500, "management.accounts_read_failed")
				return
			}
			next := ""
			if len(owners) > limit {
				owners = owners[:limit]
				next = owners[len(owners)-1].ID
			}
			if err := store.projectConsoleAdministrators(requestContext, claims.Issuer, owners, users, adminEmails); err != nil {
				fail(500, "management.accounts_read_failed")
				return
			}
			ctx.JSON(200, gin.H{"items": owners, "next_cursor": next})
			return
		}
		if ctx.Request.Method == http.MethodGet || ctx.Request.Method == http.MethodHead {
			owner, err := store.OwnerForSubject(requestContext, claims.Issuer, subject)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				fail(404, "management.owner_not_found")
				return
			}
			if err != nil {
				fail(500, "management.owner_read_failed")
				return
			}
			owner.Administrator = administrator
			ctx.JSON(200, owner)
			return
		}
		email, display, _, _, err := users.GetUserProfile(requestContext, ConsoleTenantID, subject)
		if err != nil {
			fail(500, "management.profile_read_failed")
			return
		}
		owner, created, err := store.Provision(requestContext, claims.Issuer, subject, email, display)
		if err != nil {
			fail(500, "management.owner_provision_failed")
			return
		}
		status := 200
		if created {
			status = 201
			ctx.Header("Location", OwnerPath)
		}
		owner.Administrator = administrator
		ctx.JSON(status, owner)
	}
	router.GET(AccountsPath, handler)
	router.HEAD(AccountsPath, handler)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		router.Handle(method, AccountsPath, func(ctx *gin.Context) {
			ctx.Header("Cache-Control", managementCacheControl)
			ctx.Header("Allow", "GET, HEAD, OPTIONS")
			ctx.AbortWithStatus(http.StatusMethodNotAllowed)
		})
	}
	router.GET(OwnerPath, handler)
	router.HEAD(OwnerPath, handler)
	router.PUT(OwnerPath, handler)
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		router.Handle(method, OwnerPath, func(ctx *gin.Context) {
			ctx.Header("Cache-Control", managementCacheControl)
			ctx.Header("Allow", "GET, HEAD, PUT, OPTIONS")
			ctx.AbortWithStatusJSON(http.StatusMethodNotAllowed, gin.H{"code": "management.method_not_allowed", "message": "Method is not allowed.", "request_id": newID()})
		})
	}
	return nil
}

func consoleAdministrator(verifiedEmails, adminEmails []string) bool {
	for _, verified := range verifiedEmails {
		for _, allowed := range adminEmails {
			if strings.EqualFold(verified, allowed) {
				return true
			}
		}
	}
	return false
}

func (store *Store) projectConsoleAdministrators(ctx context.Context, issuer string, owners []Owner, users ConsoleOwnerStore, adminEmails []string) error {
	if len(owners) == 0 {
		return nil
	}
	ownerIDs := make([]string, 0, len(owners))
	for _, owner := range owners {
		ownerIDs = append(ownerIDs, owner.ID)
	}
	var bindings []ownerBinding
	if err := store.db.WithContext(ctx).Where(
		clause.Eq{Column: "issuer", Value: issuer},
		clause.Eq{Column: "console_tenant_id", Value: ConsoleTenantID},
		clause.Eq{Column: "owner_account_id", Value: ownerIDs},
	).Find(&bindings).Error; err != nil {
		return err
	}
	subjects := make([]string, 0, len(bindings))
	subjectByOwner := make(map[string]string, len(bindings))
	for _, binding := range bindings {
		subjects = append(subjects, binding.Subject)
		subjectByOwner[binding.OwnerAccountID] = binding.Subject
	}
	emails, err := users.ConsoleGoogleVerifiedEmails(ctx, subjects)
	if err != nil {
		return err
	}
	for index := range owners {
		owners[index].Administrator = consoleAdministrator(emails[subjectByOwner[owners[index].ID]], adminEmails)
	}
	return nil
}
