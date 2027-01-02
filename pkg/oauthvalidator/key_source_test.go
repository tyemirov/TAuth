package oauthvalidator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	keySourceIssuer   = "https://issuer.example"
	keySourceAudience = "https://resource.example"
	keySourceScope    = "resource:read"
)

// keySource is a test issuer whose JWKS response can change between validations.
type keySource struct {
	handler    http.HandlerFunc
	requests   int
	now        time.Time
	privateKey *ecdsa.PrivateKey
	validator  *Validator
	server     *httptest.Server
}

func newKeySource(t *testing.T) *keySource {
	t.Helper()
	privateKey, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if keyErr != nil {
		t.Fatalf("generate key: %v", keyErr)
	}
	source := &keySource{now: time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC), privateKey: privateKey}
	source.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		source.requests++
		source.handler(response, request)
	}))
	t.Cleanup(source.server.Close)
	source.validator = mustValidator(t, Config{
		Issuer: keySourceIssuer, Audience: keySourceAudience, JWKSURL: source.server.URL,
		HTTPClient: source.server.Client(), Clock: func() time.Time { return source.now },
	})
	return source
}

func (source *keySource) token(t *testing.T, keyID string) string {
	t.Helper()
	return signTestAccessToken(t, source.privateKey, keyID, source.now, keySourceIssuer, keySourceAudience, keySourceScope)
}

func (source *keySource) validate(t *testing.T, keyID string) error {
	t.Helper()
	_, validateErr := source.validator.ValidateToken(context.Background(), source.token(t, keyID))
	return validateErr
}

func respondWith(status int, body string) http.HandlerFunc {
	return func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(status)
		_, _ = response.Write([]byte(body))
	}
}

func (source *keySource) healthy(t *testing.T, cacheControl string) http.HandlerFunc {
	t.Helper()
	keySet := testJWKSet(t, &source.privateKey.PublicKey, "active")
	return func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Cache-Control", cacheControl)
		if encodeErr := json.NewEncoder(response).Encode(keySet); encodeErr != nil {
			t.Errorf("encode JWKS: %v", encodeErr)
		}
	}
}

func requireUnavailable(t *testing.T, validateErr error) {
	t.Helper()
	if !errors.Is(validateErr, ErrKeySourceUnavailable) || errors.Is(validateErr, ErrInvalidToken) {
		t.Fatalf("expected only an unavailable key source, got %v", validateErr)
	}
}

func TestValidatorReportsUnavailableKeySource(t *testing.T) {
	testCases := []struct {
		name    string
		handler http.HandlerFunc
		cause   string
	}{
		{name: "server error", handler: respondWith(http.StatusInternalServerError, "secret body"), cause: "status 500"},
		{name: "not found", handler: respondWith(http.StatusNotFound, ""), cause: "status 404"},
		{name: "not JSON", handler: respondWith(http.StatusOK, "<html>"), cause: "decode"},
		{name: "no keys", handler: respondWith(http.StatusOK, `{"keys":[]}`), cause: "parse"},
		{name: "unsupported key", handler: respondWith(http.StatusOK, `{"keys":[{"kty":"RSA","kid":"active"}]}`), cause: "parse"},
		{name: "oversized", handler: respondWith(http.StatusOK, strings.Repeat(" ", maximumJWKSBytes+1)), cause: "exceeds"},
		{name: "truncated", handler: func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Content-Length", "100")
			_, _ = response.Write([]byte("{"))
		}, cause: "read"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			source := newKeySource(t)
			source.handler = testCase.handler
			validateErr := source.validate(t, "active")
			requireUnavailable(t, validateErr)
			if !strings.Contains(validateErr.Error(), testCase.cause) || strings.Contains(validateErr.Error(), "secret body") {
				t.Fatalf("expected cause %q without the response body, got %v", testCase.cause, validateErr)
			}
		})
	}
	t.Run("unreachable", func(t *testing.T) {
		source := newKeySource(t)
		source.server.Close()
		requireUnavailable(t, source.validate(t, "active"))
	})
	t.Run("invalid address", func(t *testing.T) {
		source := newKeySource(t)
		source.validator = mustValidator(t, Config{Issuer: keySourceIssuer, Audience: keySourceAudience, JWKSURL: "https://issuer.example/%zz", Clock: func() time.Time { return source.now }})
		requireUnavailable(t, source.validate(t, "active"))
	})
}

func TestValidatorRejectsUnknownKeyFromAvailableSource(t *testing.T) {
	source := newKeySource(t)
	source.handler = source.healthy(t, "public, max-age=300")
	for range 2 {
		if validateErr := source.validate(t, "unknown"); validateErr != ErrInvalidToken {
			t.Fatalf("expected invalid token, got %v", validateErr)
		}
	}
	if validateErr := source.validate(t, "active"); validateErr != nil {
		t.Fatalf("validate known key: %v", validateErr)
	}
	if source.requests != 1 {
		t.Fatalf("expected one JWKS request, got %d", source.requests)
	}
}

func TestValidatorRejectsMalformedTokenDuringOutage(t *testing.T) {
	source := newKeySource(t)
	source.server.Close()
	for _, credential := range []string{"", "not-a-token", source.token(t, "")} {
		if _, validateErr := source.validator.ValidateToken(context.Background(), credential); validateErr != ErrInvalidToken {
			t.Fatalf("expected invalid token, got %v", validateErr)
		}
	}
}

func TestValidatorTracksKeySourceOutageAndRecovery(t *testing.T) {
	source := newKeySource(t)
	available := source.healthy(t, "public, max-age=60")
	source.handler = available
	if validateErr := source.validate(t, "active"); validateErr != nil {
		t.Fatalf("validate before outage: %v", validateErr)
	}

	source.handler = respondWith(http.StatusServiceUnavailable, "")
	source.now = source.now.Add(minimumJWKSRefreshInterval + time.Second)
	requireUnavailable(t, source.validate(t, "rotated"))
	if validateErr := source.validate(t, "active"); validateErr != nil {
		t.Fatalf("validate cached key during outage: %v", validateErr)
	}

	source.now = source.now.Add(time.Minute)
	requireUnavailable(t, source.validate(t, "active"))
	requests := source.requests
	requireUnavailable(t, source.validate(t, "active"))
	if source.requests != requests {
		t.Fatalf("outage was not bounded: %d requests after %d", source.requests, requests)
	}

	source.handler = available
	source.now = source.now.Add(minimumJWKSRefreshInterval + time.Second)
	if validateErr := source.validate(t, "active"); validateErr != nil {
		t.Fatalf("validate after recovery: %v", validateErr)
	}
}

func TestValidatorReportsExpiredKeysBeforeNextRefresh(t *testing.T) {
	source := newKeySource(t)
	source.handler = source.healthy(t, "max-age=0")
	if validateErr := source.validate(t, "active"); validateErr != nil {
		t.Fatalf("validate first token: %v", validateErr)
	}
	requireUnavailable(t, source.validate(t, "active"))
	if validateErr := source.validate(t, "unknown"); validateErr != ErrInvalidToken {
		t.Fatalf("expected invalid token, got %v", validateErr)
	}
}

func TestValidatorRejectsUnknownKeyAfterWaitingForRefresh(t *testing.T) {
	source := newKeySource(t)
	available := source.healthy(t, "public, max-age=300")
	started, released := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	source.handler = func(response http.ResponseWriter, request *http.Request) {
		close(started)
		<-released
		available(response, request)
	}
	known, unknown := source.token(t, "active"), source.token(t, "unknown")
	knownResult, unknownResult := make(chan error, 1), make(chan error, 1)
	go func() {
		_, validateErr := source.validator.ValidateToken(context.Background(), known)
		knownResult <- validateErr
	}()
	<-started
	waiting := &observedContext{Context: context.Background(), observed: make(chan struct{})}
	go func() {
		_, validateErr := source.validator.ValidateToken(waiting, unknown)
		unknownResult <- validateErr
	}()
	<-waiting.observed
	release()
	if validateErr := <-knownResult; validateErr != nil {
		t.Fatalf("validate known key: %v", validateErr)
	}
	if validateErr := <-unknownResult; validateErr != ErrInvalidToken {
		t.Fatalf("expected invalid token, got %v", validateErr)
	}
}

func TestValidatorReportsOutageToWaitingRequests(t *testing.T) {
	source := newKeySource(t)
	started, released := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	source.handler = func(response http.ResponseWriter, _ *http.Request) {
		close(started)
		<-released
		response.WriteHeader(http.StatusBadGateway)
	}
	credential := source.token(t, "active")
	results := make(chan error, 2)
	validate := func(ctx context.Context) {
		_, validateErr := source.validator.ValidateToken(ctx, credential)
		results <- validateErr
	}
	go validate(context.Background())
	<-started
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, canceledErr := source.validator.ValidateToken(canceled, credential)
	requireUnavailable(t, canceledErr)
	waiting := &observedContext{Context: context.Background(), observed: make(chan struct{})}
	go validate(waiting)
	<-waiting.observed
	release()
	for range 2 {
		requireUnavailable(t, <-results)
	}
}

// observedContext reports when a validation starts to wait for the active refresh.
type observedContext struct {
	context.Context
	observed chan struct{}
}

func (ctx *observedContext) Done() <-chan struct{} {
	close(ctx.observed)
	return ctx.Context.Done()
}
