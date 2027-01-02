package oauthserver

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// serveHTTPS serves handler over TLS on listener and returns a transport that trusts its certificate.
func serveHTTPS(t *testing.T, listener net.Listener, handler http.Handler) http.RoundTripper {
	t.Helper()
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Client().Transport
}
