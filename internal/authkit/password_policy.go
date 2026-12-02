package authkit

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/tenants"
)

const errorPasswordPolicyViolation = "password_policy_violation"

func requireNewPasswordPolicy(ctx *gin.Context, policy tenants.PasswordPolicy, password string) bool {
	var violations []string
	if policy.MinimumLength > 0 && utf8.RuneCountInString(password) < policy.MinimumLength {
		violations = append(violations, fmt.Sprintf("Use at least %d characters.", policy.MinimumLength))
	}
	if policy.RequireCharacterMix && !hasPasswordCharacterMix(password) {
		violations = append(violations, "Use an uppercase letter, a lowercase letter, a number, and a symbol.")
	}
	if len(violations) == 0 {
		return true
	}
	ctx.AbortWithStatusJSON(http.StatusUnprocessableEntity, gin.H{
		"error":   errorPasswordPolicyViolation,
		"message": strings.Join(violations, " "),
		"details": gin.H{
			"minimum_length":        policy.MinimumLength,
			"require_character_mix": policy.RequireCharacterMix,
		},
	})
	return false
}

func hasPasswordCharacterMix(password string) bool {
	var upper, lower, digit, symbol bool
	for _, character := range password {
		switch {
		case unicode.IsUpper(character):
			upper = true
		case unicode.IsLower(character):
			lower = true
		case unicode.IsDigit(character):
			digit = true
		case unicode.IsPunct(character), unicode.IsSymbol(character):
			symbol = true
		}
	}
	return upper && lower && digit && symbol
}
