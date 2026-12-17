package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestHandleHealthReturnsUncachedPlainTextOK(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	contextGin, _ := gin.CreateTestContext(recorder)
	contextGin.Request = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	HandleHealth(contextGin)

	if recorder.Code != http.StatusOK || recorder.Body.String() != "OK" {
		t.Fatalf("expected 200 OK, got %d %q", recorder.Code, recorder.Body.String())
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != "text/plain; charset=utf-8" {
		t.Fatalf("expected plain text, got %q", contentType)
	}
	if cacheControl := recorder.Header().Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("expected an uncached response, got %q", cacheControl)
	}
}
