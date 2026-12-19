package authkit

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// ExpectedUserHeader names the public user ID for which a client intends an account request.
	ExpectedUserHeader        = "X-TAuth-Expected-User"
	errorExpectedUserMismatch = "expected_user_mismatch"
)

// requireExpectedUser rejects a request whose authenticated session belongs to another user than
// the client expects. Mount it after RequireSession so both checks use the same session claims.
func requireExpectedUser(request *gin.Context) {
	claims := request.MustGet("auth_claims").(*JwtCustomClaims)
	if !matchesExpectedUser(request, claims.GetUserID()) {
		return
	}
	request.Next()
}

// matchesExpectedUser writes the rejection when the request names another user than sessionUserID.
// An empty or repeated header names no single user, so it does not match.
func matchesExpectedUser(request *gin.Context, sessionUserID string) bool {
	expected := request.Request.Header.Values(ExpectedUserHeader)
	if len(expected) == 0 || (len(expected) == 1 && expected[0] == sessionUserID) {
		return true
	}
	request.AbortWithStatusJSON(http.StatusPreconditionFailed, gin.H{"error": errorExpectedUserMismatch})
	return false
}
