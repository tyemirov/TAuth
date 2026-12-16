package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
)

// uncompressedResponseLength is the longest body that Caddy's encode directive leaves unchanged.
const uncompressedResponseLength = 512

// compressingProxy forwards requests to base and encodes responses as Caddy's encode
// directive does: a compressed response gets an entity tag with the encoding name.
func compressingProxy(t *testing.T, base string, transport http.RoundTripper) *httptest.Server {
	t.Helper()
	target, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.ContentLength <= uncompressedResponseLength || strings.Contains(response.Header.Get("Cache-Control"), "no-transform") || !strings.Contains(response.Request.Header.Get("Accept-Encoding"), "gzip") {
			return nil
		}
		var encoded bytes.Buffer
		writer := gzip.NewWriter(&encoded)
		if _, err := io.Copy(writer, response.Body); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
		if err := response.Body.Close(); err != nil {
			return err
		}
		response.Body = io.NopCloser(&encoded)
		response.ContentLength = int64(encoded.Len())
		response.Header.Set("Content-Length", strconv.Itoa(encoded.Len()))
		response.Header.Set("Content-Encoding", "gzip")
		if tag := response.Header.Get("ETag"); tag != "" {
			response.Header.Set("ETag", strings.TrimSuffix(tag, `"`)+`-gzip"`)
		}
		return nil
	}
	server := httptest.NewTLSServer(proxy)
	t.Cleanup(server.Close)
	return server
}

func TestManagementRevisionsPassThroughCompressingProxy(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		_, created := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Compressed responses"), 201, "Idempotency-Key", "compressed-responses")
		providers := created.Get("Location") + "/configuration/providers"
		owner.base = compressingProxy(t, owner.base, owner.client.Transport).URL

		current, headers := owner.request("GET", providers, nil, 200)
		if headers.Get("ETag") != `"configuration-1"` {
			t.Fatalf("revision %v has entity tag %s", current["revision"], headers.Get("ETag"))
		}
		clients := []any{map[string]any{"platform": "ios", "client_id": "ios-fixture.apps.googleusercontent.com", "redirect_uris": []string{"com.example:/google"}}}
		saved, headers := owner.request("PATCH", providers, map[string]any{"google_native_clients": clients}, 200, "If-Match", headers.Get("ETag"))
		if saved["revision"] != float64(2) || headers.Get("ETag") != `"configuration-2"` {
			t.Fatalf("saved revision %v has entity tag %s", saved["revision"], headers.Get("ETag"))
		}
		owner.request("PATCH", providers, map[string]any{"google_native_clients": []any{}}, 412, "If-Match", `"configuration-1"`)
	})
}
