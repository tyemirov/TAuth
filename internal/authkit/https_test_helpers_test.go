package authkit

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
)

// newHTTPSRequest makes a recorder request that arrived over direct TLS. A target with the http
// scheme arrives in plaintext.
func newHTTPSRequest(method, target string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, target, body)
	if !strings.HasPrefix(target, "http://") {
		request.TLS = &tls.ConnectionState{}
	}
	return request
}
