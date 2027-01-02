package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/web"
)

func TestExpectedUserHeaderPassesPreflight(t *testing.T) {
	const origin = "https://app.example.com"
	middleware, err := web.PermissiveCORS([]string{origin})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(middleware)
	server := httptest.NewTLSServer(router)
	defer server.Close()
	request, err := http.NewRequest(http.MethodOptions, server.URL+"/auth/account/disable", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Access-Control-Request-Method", http.MethodPost)
	request.Header.Set("Access-Control-Request-Headers", strings.ToLower(authkit.ExpectedUserHeader))
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	for _, header := range strings.Split(response.Header.Get("Access-Control-Allow-Headers"), ",") {
		if strings.EqualFold(strings.TrimSpace(header), authkit.ExpectedUserHeader) {
			return
		}
	}
	t.Fatalf("preflight blocks %s: %d %v", authkit.ExpectedUserHeader, response.StatusCode, response.Header)
}
