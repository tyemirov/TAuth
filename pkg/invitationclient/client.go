// Package invitationclient registers and releases first-password invitations
// from a trusted application backend.
package invitationclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tyemirov/tauth/internal/invitationapi"
)

const (
	maxResponseSize = 64 * 1024
	defaultTimeout  = 30 * time.Second
	jsonMediaType   = "application/json"
)

var (
	// ErrInvalidOptions indicates an unsafe origin or incomplete service configuration.
	ErrInvalidOptions = errors.New("invitationclient: invalid service options")
	// ErrInvalidRequest indicates an invalid key, invitation ID or mailbox.
	ErrInvalidRequest = errors.New("invitationclient: invalid request")
	// ErrInvalidResponse indicates a malformed or mismatched service response.
	ErrInvalidResponse = errors.New("invitationclient: invalid response")
	// ErrTransport indicates a request whose outcome is unknown.
	ErrTransport = errors.New("invitationclient: transport failure")

	bearerPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	codePattern   = regexp.MustCompile(`^management\.[a-z][a-z0-9_]{0,79}$`)
)

// Options binds a client to an API origin, one App, one application tenant and
// the owner's invitation credential. HTTPClient supplies a transport and timeout.
type Options struct {
	BaseURL    string
	AppID      string
	TenantID   string
	Credential string
	HTTPClient *http.Client
}

// Client is safe for concurrent use. Construct it with New.
type Client struct {
	collection string
	credential string
	http       *http.Client
}

// Invitation reports delivery and acceptance separately. Enabled reports
// whether the issuer can currently write to this tenant.
type Invitation struct {
	ID                string     `json:"id"`
	Email             string     `json:"email"`
	CreatedAt         time.Time  `json:"created_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	AcceptedAt        *time.Time `json:"accepted_at,omitempty"`
	DeliveryStatus    string     `json:"delivery_status"`
	DeliveryAttemptID string     `json:"delivery_attempt_id,omitempty"`
	Expired           bool       `json:"expired"`
	Enabled           bool       `json:"enabled"`
}

// APIError preserves the HTTP status and TAuth management code. It omits
// response messages, bodies and request details that can contain private data.
type APIError struct {
	StatusCode int
	Code       string
}

func (err *APIError) Error() string {
	return fmt.Sprintf("invitationclient: TAuth returned HTTP %d", err.StatusCode)
}

// New accepts an HTTPS service origin or an HTTP loopback origin for tests
// and local development. Requests never follow redirects or use a cookie jar.
func New(options Options) (*Client, error) {
	origin, err := url.Parse(options.BaseURL)
	if err != nil || origin.Hostname() == "" || origin.User != nil || strings.ContainsAny(options.BaseURL, "?#") ||
		(origin.EscapedPath() != "" && origin.EscapedPath() != "/") || strings.HasSuffix(origin.Host, ":") {
		return nil, ErrInvalidOptions
	}
	if port := origin.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return nil, ErrInvalidOptions
		}
	}
	host := origin.Hostname()
	local := strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
	if origin.Scheme != "https" && !(origin.Scheme == "http" && local) {
		return nil, ErrInvalidOptions
	}
	if !invitationapi.ValidKey(options.AppID) || !invitationapi.ValidKey(options.TenantID) || !bearerPattern.MatchString(options.Credential) {
		return nil, ErrInvalidOptions
	}
	client := &http.Client{Timeout: defaultTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if options.HTTPClient != nil {
		client.Transport = options.HTTPClient.Transport
		client.Timeout = options.HTTPClient.Timeout
	}
	origin.Path = invitationapi.CollectionPath(options.AppID, options.TenantID)
	return &Client{collection: origin.String(), credential: options.Credential, http: client}, nil
}

// Register reserves one mailbox without sending email. Reuse requestID for
// the same operation if the response was lost.
func (client *Client) Register(ctx context.Context, requestID, email string) (Invitation, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !invitationapi.ValidKey(requestID) || !validMailbox(email) {
		return Invitation{}, ErrInvalidRequest
	}
	body, err := json.Marshal(struct {
		Email string `json:"email"`
	}{email})
	if err != nil {
		return Invitation{}, ErrInvalidRequest
	}
	invitation, err := client.request(ctx, http.MethodPost, "", requestID, body)
	if err == nil && invitation.Email != email {
		return Invitation{}, ErrInvalidResponse
	}
	return invitation, err
}

// Status reads an invitation belonging to this credential's issuer.
func (client *Client) Status(ctx context.Context, id string) (Invitation, error) {
	if !invitationapi.ValidKey(id) {
		return Invitation{}, ErrInvalidRequest
	}
	invitation, err := client.request(ctx, http.MethodGet, "/"+id, "", nil)
	if err == nil && invitation.ID != id {
		return Invitation{}, ErrInvalidResponse
	}
	return invitation, err
}

// Release authorizes delivery of the registered invitation. An explicit retry
// with the same attemptID retrieves the original delivery attempt.
func (client *Client) Release(ctx context.Context, id, attemptID string) (Invitation, error) {
	if !invitationapi.ValidKey(id) || !invitationapi.ValidKey(attemptID) {
		return Invitation{}, ErrInvalidRequest
	}
	invitation, err := client.request(ctx, http.MethodPost, "/"+id+"/releases", attemptID, []byte("{}"))
	if err == nil && (invitation.ID != id || invitation.DeliveryAttemptID != attemptID) {
		return Invitation{}, ErrInvalidResponse
	}
	return invitation, err
}

func validMailbox(email string) bool {
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email
}

func (client *Client) request(ctx context.Context, method, path, key string, body []byte) (Invitation, error) {
	request, err := http.NewRequestWithContext(ctx, method, client.collection+path, bytes.NewReader(body))
	if err != nil {
		return Invitation{}, ErrInvalidRequest
	}
	request.Header.Set("Authorization", "Bearer "+client.credential)
	request.Header.Set("Accept", jsonMediaType)
	if method == http.MethodPost {
		request.Header.Set("Content-Type", jsonMediaType)
		request.Header.Set("Idempotency-Key", key)
		// net/http can replay requests with an idempotency key and a rewindable
		// body. The calling application decides when to retry a write.
		request.GetBody = nil
	}
	response, err := client.http.Do(request)
	if err != nil {
		return Invitation{}, transportError(err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return Invitation{}, transportError(err)
	}
	if len(payload) > maxResponseSize {
		return Invitation{}, ErrInvalidResponse
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != jsonMediaType {
		return Invitation{}, ErrInvalidResponse
	}
	if response.StatusCode >= 400 {
		var failure struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(payload, &failure) != nil || !codePattern.MatchString(failure.Code) || strings.Contains(failure.Code, client.credential) {
			return Invitation{}, ErrInvalidResponse
		}
		return Invitation{}, &APIError{StatusCode: response.StatusCode, Code: failure.Code}
	}
	if response.StatusCode != http.StatusOK && !(method == http.MethodPost && response.StatusCode == http.StatusCreated) {
		return Invitation{}, ErrInvalidResponse
	}
	return decodeInvitation(payload)
}

func transportError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%w: %w", ErrTransport, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", ErrTransport, context.DeadlineExceeded)
	default:
		return ErrTransport
	}
}

func decodeInvitation(payload []byte) (Invitation, error) {
	var result struct {
		Invitation
		Enabled *bool `json:"enabled"`
		Expired *bool `json:"expired"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Enabled == nil || result.Expired == nil ||
		!invitationapi.ValidKey(result.ID) || !validMailbox(result.Email) || result.CreatedAt.IsZero() || !result.ExpiresAt.After(result.CreatedAt) {
		return Invitation{}, ErrInvalidResponse
	}
	switch result.DeliveryStatus {
	case "registered":
		if result.DeliveryAttemptID != "" || result.AcceptedAt != nil {
			return Invitation{}, ErrInvalidResponse
		}
	case "sending", "queued", "sent", "failed", "uncertain":
		if !invitationapi.ValidKey(result.DeliveryAttemptID) {
			return Invitation{}, ErrInvalidResponse
		}
	default:
		return Invitation{}, ErrInvalidResponse
	}
	result.Invitation.Enabled = *result.Enabled
	result.Invitation.Expired = *result.Expired
	return result.Invitation, nil
}
