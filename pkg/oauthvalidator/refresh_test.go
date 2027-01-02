package oauthvalidator

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestValidatorKeepsRefreshAfterFirstRequestIsCancelled(t *testing.T) {
	testCases := []struct {
		name string
		// joinBeforeCancel starts the second request before the first one is cancelled.
		joinBeforeCancel bool
	}{
		{name: "waiting request", joinBeforeCancel: true},
		{name: "later request", joinBeforeCancel: false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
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
			credential := source.token(t, "active")
			validate := func(ctx context.Context) <-chan error {
				result := make(chan error, 1)
				go func() {
					_, validateErr := source.validator.ValidateToken(ctx, credential)
					result <- validateErr
				}()
				return result
			}

			firstContext, cancelFirst := context.WithCancel(context.Background())
			defer cancelFirst()
			firstResult := validate(firstContext)
			<-started
			secondContext := &observedContext{Context: context.Background(), observed: make(chan struct{})}
			var secondResult <-chan error
			if testCase.joinBeforeCancel {
				secondResult = validate(secondContext)
				<-secondContext.observed
			}

			// The key server still holds the response, so the first request returns only because of its cancellation.
			cancelFirst()
			firstErr := <-firstResult
			requireUnavailable(t, firstErr)
			if !strings.Contains(firstErr.Error(), context.Canceled.Error()) {
				t.Fatalf("expected the cancellation as the cause, got %v", firstErr)
			}

			if !testCase.joinBeforeCancel {
				secondResult = validate(secondContext)
				select {
				case <-secondContext.observed:
				case secondErr := <-secondResult:
					t.Fatalf("later request did not wait for the refresh: %v", secondErr)
				}
			}
			release()
			if secondErr := <-secondResult; secondErr != nil {
				t.Fatalf("validate second request: %v", secondErr)
			}
			if validateErr := source.validate(t, "active"); validateErr != nil {
				t.Fatalf("validate after the refresh: %v", validateErr)
			}
			if source.requests != 1 {
				t.Fatalf("expected one JWKS request, got %d", source.requests)
			}
		})
	}
}

// requestValueKey identifies a value that belongs to one request.
type requestValueKey struct{}

func TestValidatorRefreshDoesNotUseRequestValues(t *testing.T) {
	source := newKeySource(t)
	source.handler = source.healthy(t, "public, max-age=300")
	transport := source.server.Client().Transport
	var observed any
	source.validator = mustValidator(t, Config{
		Issuer: keySourceIssuer, Audience: keySourceAudience, JWKSURL: source.server.URL, Clock: func() time.Time { return source.now },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			observed = request.Context().Value(requestValueKey{})
			return transport.RoundTrip(request)
		})},
	})
	requestContext := context.WithValue(context.Background(), requestValueKey{}, "first request")
	if _, validateErr := source.validator.ValidateToken(requestContext, source.token(t, "active")); validateErr != nil {
		t.Fatalf("validate token: %v", validateErr)
	}
	if observed != nil {
		t.Fatalf("shared JWKS request used the value of one request: %v", observed)
	}
}

func TestValidatorRecoversAfterMissingContext(t *testing.T) {
	source := newKeySource(t)
	source.handler = source.healthy(t, "public, max-age=300")
	credential := source.token(t, "active")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected a panic for a missing context")
			}
		}()
		var missing context.Context
		_, _ = source.validator.ValidateToken(missing, credential)
	}()

	result := make(chan error, 1)
	go func() {
		_, validateErr := source.validator.ValidateToken(context.Background(), credential)
		result <- validateErr
	}()
	select {
	case validateErr := <-result:
		if validateErr != nil {
			t.Fatalf("validate after a missing context: %v", validateErr)
		}
	case <-time.After(defaultJWKSRequestTimeout):
		t.Fatal("validator stayed locked after a missing context")
	}
}

// roundTripFunc is an HTTP transport without a network connection.
type roundTripFunc func(request *http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

// stalledBody is a response body that sends no data until its request ends.
type stalledBody struct{ ctx context.Context }

func (body stalledBody) Read([]byte) (int, error) {
	<-body.ctx.Done()
	return 0, body.ctx.Err()
}

func (body stalledBody) Close() error { return nil }

func TestValidatorBoundsRefreshTime(t *testing.T) {
	stalledResponse := func(request *http.Request) (*http.Response, error) {
		<-request.Context().Done()
		return nil, request.Context().Err()
	}
	stalledDocument := func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: stalledBody{ctx: request.Context()}, Request: request}, nil
	}
	testCases := []struct {
		name          string
		clientTimeout time.Duration
		stalled       roundTripFunc
		expected      time.Duration
	}{
		{name: "client without timeout", stalled: stalledResponse, expected: defaultJWKSRequestTimeout},
		{name: "client without timeout and stalled document", stalled: stalledDocument, expected: defaultJWKSRequestTimeout},
		{name: "shorter client timeout", clientTimeout: 2 * time.Second, stalled: stalledResponse, expected: 2 * time.Second},
		{name: "longer client timeout", clientTimeout: 20 * time.Second, stalled: stalledResponse, expected: 20 * time.Second},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			keys := newKeySource(t)
			document := testJWKSetJSON(t, keys)
			synctest.Test(t, func(t *testing.T) {
				requests, roundTrip := 0, testCase.stalled
				validator := mustValidator(t, Config{
					Issuer: keySourceIssuer, Audience: keySourceAudience, JWKSURL: "https://issuer.example/oauth/jwks",
					HTTPClient: &http.Client{Timeout: testCase.clientTimeout, Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
						requests++
						return roundTrip(request)
					})},
				})
				validate := func() error {
					credential := signTestAccessToken(t, keys.privateKey, "active", time.Now(), keySourceIssuer, keySourceAudience, keySourceScope)
					_, validateErr := validator.ValidateToken(context.Background(), credential)
					return validateErr
				}

				startedAt := time.Now()
				results := make(chan error, 2)
				for range 2 {
					go func() { results <- validate() }()
				}
				for range 2 {
					requireUnavailable(t, <-results)
				}
				if elapsed := time.Since(startedAt); elapsed != testCase.expected {
					t.Fatalf("expected the refresh to end after %s, got %s", testCase.expected, elapsed)
				}

				roundTrip = func(request *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(document)), Request: request}, nil
				}
				requireUnavailable(t, validate())
				if requests != 1 {
					t.Fatalf("expected one JWKS request before the next permitted refresh, got %d", requests)
				}
				time.Sleep(minimumJWKSRefreshInterval)
				if validateErr := validate(); validateErr != nil {
					t.Fatalf("validate after recovery: %v", validateErr)
				}
			})
		})
	}
}

func testJWKSetJSON(t *testing.T, source *keySource) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	source.healthy(t, "")(recorder, nil)
	return recorder.Body.String()
}
