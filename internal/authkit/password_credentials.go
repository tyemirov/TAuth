package authkit

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	passwordBcryptCost           = bcrypt.DefaultCost
	passwordMaxBytes             = 72
	passwordMinCodePoints        = 15
	passwordCredentialTimingHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOhiG6MQT2Vjex6Dh2M1ngqRh5JalXH1V6"
)

var (
	ErrPasswordCredentialInvalid = errors.New("password_auth.invalid_credentials")
	ErrPasswordCredentialConfig  = errors.New("password_auth.invalid_config")
)

// PasswordCredentialSeed describes one configured password credential.
type PasswordCredentialSeed struct {
	UserEmail    string
	DisplayName  string
	AvatarURL    string
	PasswordHash string
}

// PasswordCredentialProfile is the trusted profile returned after password verification.
type PasswordCredentialProfile struct {
	AccountID   string
	UserEmail   string
	DisplayName string
	AvatarURL   string
}

type passwordCredential struct {
	accountID       string
	userEmail       string
	displayName     string
	avatarURL       string
	passwordHash    string
	verified        bool
	managedByConfig bool
}

type passwordHashComparer func(hashedPassword []byte, password []byte) error

// MemoryPasswordCredentialStore stores password credentials in memory.
type MemoryPasswordCredentialStore struct {
	now                  func() time.Time
	abuseBudgets         map[string]abuseBudgetRecord
	passwordFailures     map[string]passwordFailureRecord
	githubCredentials    map[githubCredentialIdentity][]byte
	mu                   sync.RWMutex
	tenants              map[string]map[string]passwordCredential
	accounts             map[string]map[string]*accountRecord
	identities           map[string]map[string]accountIdentityRecord
	challenges           map[string]map[string]*accountChallengeRecord
	invitations          map[string]*passwordInvitationRecord
	passwordHashComparer passwordHashComparer
}

// NewMemoryPasswordCredentialStore constructs an empty in-memory credential store.
func NewMemoryPasswordCredentialStore() *MemoryPasswordCredentialStore {
	return &MemoryPasswordCredentialStore{
		now:                  time.Now,
		abuseBudgets:         make(map[string]abuseBudgetRecord),
		passwordFailures:     make(map[string]passwordFailureRecord),
		githubCredentials:    make(map[githubCredentialIdentity][]byte),
		tenants:              make(map[string]map[string]passwordCredential),
		accounts:             make(map[string]map[string]*accountRecord),
		identities:           make(map[string]map[string]accountIdentityRecord),
		challenges:           make(map[string]map[string]*accountChallengeRecord),
		passwordHashComparer: bcrypt.CompareHashAndPassword,
	}
}

// HashPassword returns a bcrypt hash suitable for password credential seeding.
func HashPassword(password string) (string, error) {
	if err := validatePlainPassword(password); err != nil {
		return "", err
	}
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < passwordMinCodePoints {
		return "", fmt.Errorf("%w: password_too_short_or_invalid_utf8", ErrPasswordCredentialConfig)
	}
	hashBytes, hashErr := bcrypt.GenerateFromPassword([]byte(password), passwordBcryptCost)
	if hashErr != nil {
		return "", fmt.Errorf("password_auth.hash: %w", hashErr)
	}
	return string(hashBytes), nil
}

// UpsertPasswordCredential inserts or replaces one password credential.
func (store *MemoryPasswordCredentialStore) UpsertPasswordCredential(ctx context.Context, tenantID string, credential PasswordCredentialSeed) error {
	normalizedCredential, normalizeErr := normalizePasswordCredentialSeed(credential)
	if normalizeErr != nil {
		return normalizeErr
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.ensureAccountMaps(tenantID)
	if previous, exists := store.tenants[tenantID][normalizedCredential.userEmail]; exists {
		normalizedCredential.accountID = previous.accountID
	}
	key := identityKey(accountProviderPassword, normalizedCredential.userEmail)
	if identity, exists := store.identities[tenantID][key]; exists {
		if normalizedCredential.accountID != "" && normalizedCredential.accountID != identity.accountID {
			return ErrAccountExists
		}
		normalizedCredential.accountID = identity.accountID
	}
	if normalizedCredential.accountID == "" {
		id, err := store.newOpaqueAccountIDLocked(tenantID)
		if err != nil {
			return err
		}
		normalizedCredential.accountID = id
		store.accounts[tenantID][id] = &accountRecord{accountID: id, userID: id, userEmail: normalizedCredential.userEmail, displayName: normalizedCredential.displayName, avatarURL: normalizedCredential.avatarURL, state: accountStateActive, roles: []string{defaultUserRole}}
	}
	account := store.accounts[tenantID][normalizedCredential.accountID]
	if account == nil {
		return ErrAccountNotFound
	}
	if account.state != accountStateActive {
		return ErrAccountNotActive
	}
	if !account.displayNameOverride {
		account.displayName = normalizedCredential.displayName
	}
	account.avatarURL = normalizedCredential.avatarURL
	store.identities[tenantID][key] = accountIdentityRecord{accountID: normalizedCredential.accountID, provider: accountProviderPassword, providerID: normalizedCredential.userEmail}
	store.tenants[tenantID][normalizedCredential.userEmail] = normalizedCredential
	return nil
}

// ReconcilePasswordCredentials removes tenant credentials absent from the current config.
func (store *MemoryPasswordCredentialStore) ReconcilePasswordCredentials(ctx context.Context, tenantID string, configuredEmails []string) error {
	configuredEmailSet, normalizeErr := normalizePasswordEmailSet(configuredEmails)
	if normalizeErr != nil {
		return normalizeErr
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	tenantCredentials := store.tenants[tenantID]
	for credentialEmail, credential := range tenantCredentials {
		if !credential.managedByConfig {
			continue
		}
		if _, exists := configuredEmailSet[credentialEmail]; !exists {
			delete(tenantCredentials, credentialEmail)
		}
	}
	if len(tenantCredentials) == 0 {
		delete(store.tenants, tenantID)
	}
	return nil
}

// AuthenticatePassword verifies a password credential and returns its profile.
func (store *MemoryPasswordCredentialStore) AuthenticatePassword(ctx context.Context, tenantID string, userEmail string, password string) (PasswordCredentialProfile, error) {
	normalizedEmail, emailErr := normalizePasswordEmail(userEmail)
	if emailErr != nil {
		return PasswordCredentialProfile{}, ErrPasswordCredentialInvalid
	}
	if err := validatePlainPassword(password); err != nil {
		return PasswordCredentialProfile{}, ErrPasswordCredentialInvalid
	}
	if err := store.reserveAuthenticationBudget(ctx, "password", tenantID, normalizedEmail, 5, 30); err != nil {
		return PasswordCredentialProfile{}, err
	}
	ticket, attemptErr := store.reservePasswordAttempt(ctx, tenantID, normalizedEmail)
	if attemptErr != nil {
		return PasswordCredentialProfile{}, attemptErr
	}
	store.mu.RLock()
	tenantCredentials := store.tenants[tenantID]
	credential, exists := tenantCredentials[normalizedEmail]
	accountState := ""
	if exists && credential.accountID != "" {
		account := store.accounts[tenantID][credential.accountID]
		if account != nil {
			accountState = account.state
		}
	}
	store.mu.RUnlock()
	if !exists {
		_ = store.passwordHashComparer([]byte(passwordCredentialTimingHash), []byte(password))
		return PasswordCredentialProfile{}, ErrPasswordCredentialInvalid
	}
	if compareErr := store.passwordHashComparer([]byte(credential.passwordHash), []byte(password)); compareErr != nil {
		return PasswordCredentialProfile{}, ErrPasswordCredentialInvalid
	}
	if !credential.verified {
		return PasswordCredentialProfile{}, ErrAccountNotActive
	}
	if accountState == accountStateDisabled {
		return PasswordCredentialProfile{}, ErrAccountDisabled
	}
	if accountState != "" && accountState != accountStateActive {
		return PasswordCredentialProfile{}, ErrAccountNotActive
	}
	if err := store.clearPasswordAttempt(ctx, tenantID, normalizedEmail, ticket); err != nil {
		return PasswordCredentialProfile{}, err
	}
	return PasswordCredentialProfile{
		AccountID:   credential.accountID,
		UserEmail:   credential.userEmail,
		DisplayName: credential.displayName,
		AvatarURL:   credential.avatarURL,
	}, nil
}

func normalizePasswordCredentialSeed(credential PasswordCredentialSeed) (passwordCredential, error) {
	normalizedEmail, emailErr := normalizePasswordEmail(credential.UserEmail)
	if emailErr != nil {
		return passwordCredential{}, fmt.Errorf("%w: email", ErrPasswordCredentialConfig)
	}
	passwordHash := strings.TrimSpace(credential.PasswordHash)
	if passwordHash == "" {
		return passwordCredential{}, fmt.Errorf("%w: password_hash", ErrPasswordCredentialConfig)
	}
	if _, hashErr := bcrypt.Cost([]byte(passwordHash)); hashErr != nil {
		return passwordCredential{}, fmt.Errorf("%w: password_hash", ErrPasswordCredentialConfig)
	}
	displayName := strings.TrimSpace(credential.DisplayName)
	if displayName == "" {
		displayName = normalizedEmail
	}
	return passwordCredential{
		userEmail:       normalizedEmail,
		displayName:     displayName,
		avatarURL:       strings.TrimSpace(credential.AvatarURL),
		passwordHash:    passwordHash,
		verified:        true,
		managedByConfig: true,
	}, nil
}

func normalizePasswordEmail(rawEmail string) (string, error) {
	trimmedEmail := strings.TrimSpace(rawEmail)
	if trimmedEmail == "" {
		return "", fmt.Errorf("password_auth.email_missing")
	}
	normalizedEmail := strings.ToLower(trimmedEmail)
	parsedAddress, parseErr := mail.ParseAddress(normalizedEmail)
	if parseErr != nil {
		return "", parseErr
	}
	if parsedAddress.Address != normalizedEmail {
		return "", fmt.Errorf("password_auth.email_invalid")
	}
	return normalizedEmail, nil
}

func normalizePasswordEmailSet(rawEmails []string) (map[string]struct{}, error) {
	emailSet := make(map[string]struct{}, len(rawEmails))
	for _, rawEmail := range rawEmails {
		normalizedEmail, emailErr := normalizePasswordEmail(rawEmail)
		if emailErr != nil {
			return nil, fmt.Errorf("%w: email", ErrPasswordCredentialConfig)
		}
		emailSet[normalizedEmail] = struct{}{}
	}
	return emailSet, nil
}

func validatePlainPassword(password string) error {
	if password == "" {
		return fmt.Errorf("%w: password", ErrPasswordCredentialConfig)
	}
	if len([]byte(password)) > passwordMaxBytes {
		return fmt.Errorf("%w: password_too_long", ErrPasswordCredentialConfig)
	}
	return nil
}
