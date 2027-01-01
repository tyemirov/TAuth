package testsupport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	appleFixtureIssuer = "https://appleid.apple.com"
	appleFixtureKeyID  = "apple-fixture-key"
)

// Apple is a local Sign in with Apple token and key server. It accepts a signed
// ID token as the authorization code, so each test selects the account.
type Apple struct {
	Server *httptest.Server
	// ClientPrivateKey is the PEM key that a tenant uses to sign Apple client secrets.
	ClientPrivateKey string
	identityKey      *rsa.PrivateKey
}

// NewApple starts the deterministic provider.
func NewApple() (*Apple, error) {
	identityKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("fixture.apple_identity_key: %w", err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("fixture.apple_client_key: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, fmt.Errorf("fixture.apple_client_key: %w", err)
	}
	provider := &Apple{
		ClientPrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})),
		identityKey:      identityKey,
	}
	provider.Server = httptest.NewTLSServer(http.HandlerFunc(provider.serve))
	return provider, nil
}

// AuthorizationCode returns a code for one verified Apple account and login nonce.
func (provider *Apple) AuthorizationCode(audience, subject, email, nonce string) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": appleFixtureIssuer, "aud": audience, "sub": subject, "email": email, "email_verified": "true",
		"nonce": nonce, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	token.Header["kid"] = appleFixtureKeyID
	return token.SignedString(provider.identityKey)
}

func (provider *Apple) serve(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Content-Type", "application/json")
	switch request.URL.Path {
	case "/auth/keys":
		_ = json.NewEncoder(response).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": appleFixtureKeyID, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(provider.identityKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(provider.identityKey.E)).Bytes()),
		}}})
	case "/auth/token":
		if err := request.ParseForm(); err != nil || request.PostForm.Get("client_secret") == "" {
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(response).Encode(map[string]string{"id_token": request.PostForm.Get("code"), "refresh_token": "fixture-refresh"})
	default:
		response.WriteHeader(http.StatusNotFound)
	}
}

// GrantCipher encrypts provider grants with a key that lasts for one test.
type GrantCipher struct{ aead cipher.AEAD }

// NewGrantCipher creates a cipher with a random key.
func NewGrantCipher() (GrantCipher, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return GrantCipher{}, fmt.Errorf("fixture.grant_cipher: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return GrantCipher{}, fmt.Errorf("fixture.grant_cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return GrantCipher{}, fmt.Errorf("fixture.grant_cipher: %w", err)
	}
	return GrantCipher{aead}, nil
}

// SealProviderGrant encrypts one grant for its binding.
func (box GrantCipher) SealProviderGrant(binding string, value []byte) ([]byte, error) {
	nonce := make([]byte, box.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("fixture.grant_seal: %w", err)
	}
	return box.aead.Seal(nonce, nonce, value, []byte(binding)), nil
}

// OpenProviderGrant decrypts one grant for its binding.
func (box GrantCipher) OpenProviderGrant(binding string, value []byte) ([]byte, error) {
	if len(value) < box.aead.NonceSize() {
		return nil, fmt.Errorf("fixture.grant_open: short ciphertext")
	}
	return box.aead.Open(nil, value[:box.aead.NonceSize()], value[box.aead.NonceSize():], []byte(binding))
}

// SealAuthorizationCode encrypts one code for its binding.
func (box GrantCipher) SealAuthorizationCode(binding string, value []byte) ([]byte, error) {
	return box.SealProviderGrant(binding, value)
}

// OpenAuthorizationCode decrypts one code for its binding.
func (box GrantCipher) OpenAuthorizationCode(binding string, value []byte) ([]byte, error) {
	return box.OpenProviderGrant(binding, value)
}
