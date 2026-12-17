package web

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const healthyResponseBody = "OK"

// HandleHealth reports that the TAuth HTTP process is ready to accept API requests.
func HandleHealth(contextGin *gin.Context) {
	contextGin.Header("Cache-Control", "no-store")
	contextGin.String(http.StatusOK, healthyResponseBody)
}
