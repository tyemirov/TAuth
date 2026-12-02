package authkit

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const passwordInvitationPreviewsPath = "/auth/password/invitation-previews"

func mountPasswordInvitationPreviews(router gin.IRouter, registry TenantRegistry, accounts AccountManagementStore) {
	router.POST(passwordInvitationPreviewsPath, func(ctx *gin.Context) {
		ctx.Header("Cache-Control", "no-store")
		ctx.Next()
	}, RequireCredentialTransport(registry), boundedAuthBody, func(ctx *gin.Context) {
		tenantID, resolved := resolveTenantIDRequired(ctx, registry)
		if !resolved {
			logAuthError("auth.tenant.missing", errMissingTenantContext)
			ctx.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		config := registry.Config(tenantID)
		invitations, available := accounts.(PasswordInvitationStore)
		if !available || !config.PasswordAuthEnabled || config.PasswordInvitationURL == "" {
			ctx.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "password_invitation_not_configured"})
			return
		}
		mediaType, _, err := mime.ParseMediaType(ctx.GetHeader("Content-Type"))
		if err != nil || mediaType != "application/json" {
			ctx.AbortWithStatusJSON(http.StatusUnsupportedMediaType, gin.H{"error": "invalid_content_type"})
			return
		}
		var input struct {
			Token string `json:"token"`
		}
		decoder := json.NewDecoder(ctx.Request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || strings.TrimSpace(input.Token) == "" {
			ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		email, err := invitations.PreviewPasswordInvitation(withRequestSource(ctx.Request.Context(), ctx.Request), tenantID, input.Token, config.AllowedUsers)
		if errors.Is(err, ErrAuthenticationRateLimited) {
			ctx.Header("Retry-After", "60")
			ctx.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate_limited"})
			return
		}
		if errors.Is(err, ErrAccountChallengeInvalid) {
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": errorAccountChallengeInvalid})
			return
		}
		if err != nil {
			logAuthError("auth.account.invitation_preview", err)
			ctx.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		ctx.JSON(http.StatusOK, struct {
			Email string `json:"email"`
		}{Email: email})
	})
}
