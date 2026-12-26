package authkit

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// PasswordInvitationDeliveryStatus records the known outcome of dispatch.
type PasswordInvitationDeliveryStatus string

const (
	// PasswordInvitationDeliveryRegistered reserves a recipient before any setup link exists.
	PasswordInvitationDeliveryRegistered PasswordInvitationDeliveryStatus = "registered"
	PasswordInvitationDeliverySending    PasswordInvitationDeliveryStatus = "sending"
	PasswordInvitationDeliveryQueued     PasswordInvitationDeliveryStatus = "queued"
	PasswordInvitationDeliverySent       PasswordInvitationDeliveryStatus = "sent"
	PasswordInvitationDeliveryFailed     PasswordInvitationDeliveryStatus = "failed"
	PasswordInvitationDeliveryUncertain  PasswordInvitationDeliveryStatus = "uncertain"
)

var (
	ErrPasswordInvitationConflict   = errors.New("password_invitation.conflict")
	ErrPasswordInvitationNotAllowed = errors.New("password_invitation.not_allowed")
	ErrPasswordInvitationInvalid    = errors.New("password_invitation.invalid")
)

const passwordInvitationPurpose = "password_invitation"
const maximumPasswordInvitationListLimit = 100
const passwordInvitationAcceptanceOperation = "password_invitation_acceptance"
const passwordInvitationPreviewOperation = "password_invitation_preview"
const passwordInvitationSendingTTL = time.Minute

// PasswordInvitation is the owner-private metadata for a password setup link.
type PasswordInvitation struct {
	ID             string                           `json:"id"`
	Email          string                           `json:"email"`
	CreatedAt      time.Time                        `json:"created_at"`
	ExpiresAt      time.Time                        `json:"expires_at"`
	AcceptedAt     *time.Time                       `json:"accepted_at,omitempty"`
	DeliveryStatus PasswordInvitationDeliveryStatus `json:"delivery_status"`
	NotificationID string                           `json:"notification_id,omitempty"`
	AttemptID      string                           `json:"delivery_attempt_id,omitempty"`
	Expired        bool                             `json:"expired,omitempty"`
	Created        bool                             `json:"-"`
}

// IssuedPasswordInvitation includes the token only for the fresh internal dispatch.
type IssuedPasswordInvitation struct {
	Invitation PasswordInvitation
	Token      string
}

// PasswordInvitationStore persists setup links without issuing credentials until acceptance.
type PasswordInvitationStore interface {
	IssuePasswordInvitation(context.Context, string, string, string, string, time.Time) (IssuedPasswordInvitation, error)
	RecordPasswordInvitationDelivery(context.Context, string, string, PasswordInvitationDeliveryStatus, string) (PasswordInvitation, error)
	ListPasswordInvitations(context.Context, string, int) ([]PasswordInvitation, error)
	GetPasswordInvitation(context.Context, string, string) (PasswordInvitation, error)
	PreviewPasswordInvitation(context.Context, string, string, map[string]struct{}) (string, error)
	CompletePasswordInvitation(context.Context, string, string, string, map[string]struct{}) (AccountProfile, error)
}

type passwordInvitationRecord struct {
	ID             string    `gorm:"primaryKey"`
	TenantID       string    `gorm:"not null;uniqueIndex:idx_invitation_request;index:idx_invitation_email"`
	OwnerID        string    `gorm:"not null;uniqueIndex:idx_invitation_request"`
	IdempotencyKey string    `gorm:"not null;uniqueIndex:idx_invitation_request"`
	Email          string    `gorm:"not null;index:idx_invitation_email"`
	Purpose        string    `gorm:"not null"`
	TokenHash      string    `gorm:"not null;uniqueIndex"`
	CreatedAt      time.Time `gorm:"not null;autoCreateTime:false"`
	ExpiresAt      time.Time `gorm:"not null;index"`
	AcceptedAt     *time.Time
	AccountID      string `gorm:"index"`
	InvalidatedAt  *time.Time
	DeliveryStatus PasswordInvitationDeliveryStatus `gorm:"not null"`
	NotificationID string                           `gorm:"not null"`
	AttemptID      string                           `gorm:"column:delivery_attempt_id;not null;default:''"`
	ReleasedAt     *time.Time
}

func (passwordInvitationRecord) TableName() string { return "password_invitations" }

func (record passwordInvitationRecord) metadata(now time.Time) PasswordInvitation {
	invitation := PasswordInvitation{ID: record.ID, Email: record.Email, CreatedAt: record.CreatedAt, ExpiresAt: record.ExpiresAt, DeliveryStatus: record.DeliveryStatus, NotificationID: record.NotificationID}
	invitation.Expired = record.AcceptedAt == nil && !record.ExpiresAt.After(now)
	invitation.AttemptID = record.AttemptID
	dispatched := record.CreatedAt
	if record.ReleasedAt != nil {
		dispatched = *record.ReleasedAt
	}
	if invitation.DeliveryStatus == PasswordInvitationDeliverySending && !dispatched.Add(passwordInvitationSendingTTL).After(now) {
		invitation.DeliveryStatus = PasswordInvitationDeliveryUncertain
	}
	if record.AcceptedAt != nil {
		accepted := *record.AcceptedAt
		invitation.AcceptedAt = &accepted
	}
	return invitation
}

func newPasswordInvitation(tenantID, ownerID, key, email string, expiresAt, now time.Time) (passwordInvitationRecord, error) {
	normalized, err := normalizePasswordEmail(email)
	if err != nil || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(ownerID) == "" || strings.TrimSpace(key) == "" || len(key) > 256 || !expiresAt.After(now) {
		return passwordInvitationRecord{}, ErrPasswordInvitationInvalid
	}
	return passwordInvitationRecord{TenantID: tenantID, OwnerID: ownerID, IdempotencyKey: key, Email: normalized, Purpose: passwordInvitationPurpose, CreatedAt: now.UTC(), ExpiresAt: expiresAt.UTC(), DeliveryStatus: PasswordInvitationDeliverySending}, nil
}

func (record *passwordInvitationRecord) issueToken() (string, error) {
	token, tokenHash, err := generateRefreshOpaque()
	if err != nil {
		return "", fmt.Errorf("password_invitation.token: %w", err)
	}
	id, err := newOpaqueAccountID()
	if err != nil {
		return "", err
	}
	record.ID, record.TokenHash = id, tokenHash
	return token, nil
}

func invitationDeliveryChange(record passwordInvitationRecord, status PasswordInvitationDeliveryStatus, notificationID string) error {
	switch status {
	case PasswordInvitationDeliverySending, PasswordInvitationDeliveryQueued, PasswordInvitationDeliverySent, PasswordInvitationDeliveryFailed, PasswordInvitationDeliveryUncertain:
	default:
		return ErrPasswordInvitationInvalid
	}
	if record.NotificationID != "" && record.NotificationID != notificationID {
		return ErrPasswordInvitationConflict
	}
	if record.DeliveryStatus == status {
		return nil
	}
	switch record.DeliveryStatus {
	case PasswordInvitationDeliverySending, PasswordInvitationDeliveryUncertain:
		if status != PasswordInvitationDeliverySending {
			return nil
		}
	case PasswordInvitationDeliveryQueued:
		if status == PasswordInvitationDeliverySent || status == PasswordInvitationDeliveryFailed || status == PasswordInvitationDeliveryUncertain {
			return nil
		}
	}
	return ErrPasswordInvitationConflict
}

func (store *MemoryPasswordCredentialStore) invitationAccountExistsLocked(tenantID, email string) bool {
	if _, exists := store.tenants[tenantID][email]; exists {
		return true
	}
	if _, exists := store.identities[tenantID][identityKey(accountProviderPassword, email)]; exists {
		return true
	}
	for _, account := range store.accounts[tenantID] {
		if normalizeUserEmail(account.userEmail) == email {
			return true
		}
	}
	return false
}

// IssuePasswordInvitation retains a pending link and returns its token once.
func (store *MemoryPasswordCredentialStore) IssuePasswordInvitation(ctx context.Context, tenantID, ownerID, key, email string, expiresAt time.Time) (IssuedPasswordInvitation, error) {
	if err := ctx.Err(); err != nil {
		return IssuedPasswordInvitation{}, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().UTC()
	record, err := newPasswordInvitation(tenantID, ownerID, key, email, expiresAt, now)
	if err != nil {
		return IssuedPasswordInvitation{}, err
	}
	if store.invitations == nil {
		store.invitations = make(map[string]*passwordInvitationRecord)
	}
	for _, previous := range store.invitations {
		if previous.TenantID == tenantID && previous.OwnerID == ownerID && previous.IdempotencyKey == key {
			if previous.Email != record.Email {
				return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
			}
			return IssuedPasswordInvitation{Invitation: previous.metadata(now)}, nil
		}
	}
	activeTotal, activeTenant := 0, 0
	var replaceable []*passwordInvitationRecord
	for _, previous := range store.invitations {
		if previous.AcceptedAt == nil && previous.InvalidatedAt == nil && previous.ExpiresAt.After(now) {
			if previous.TenantID == tenantID && previous.Email == record.Email && previous.DeliveryStatus == PasswordInvitationDeliveryFailed && previous.NotificationID == "" {
				replaceable = append(replaceable, previous)
				continue
			}
			activeTotal++
			if previous.TenantID == tenantID {
				activeTenant++
				if previous.Email == record.Email {
					return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
				}
			}
		}
	}
	store.ensureAccountMaps(tenantID)
	store.cleanupExpiredLocked(now.Unix())
	if store.invitationAccountExistsLocked(tenantID, record.Email) {
		return IssuedPasswordInvitation{}, ErrAccountExists
	}
	if activeTenant >= transientTenantCapacity || activeTotal >= transientGlobalCapacity {
		return IssuedPasswordInvitation{}, ErrTransientCapacity
	}
	budgets := passwordInvitationBudgets(tenantID, ownerID)
	for _, budget := range budgets {
		if store.abuseBudgets[budget.key].Attempts >= budget.limit {
			return IssuedPasswordInvitation{}, ErrAuthenticationRateLimited
		}
	}
	missing := 0
	for _, budget := range budgets {
		if _, exists := store.abuseBudgets[budget.key]; !exists {
			missing++
		}
	}
	if len(store.abuseBudgets)+missing > maximumAbuseBudgetRecords {
		return IssuedPasswordInvitation{}, ErrAuthenticationRateLimited
	}
	token, err := record.issueToken()
	if err != nil {
		return IssuedPasswordInvitation{}, err
	}
	for _, previous := range store.invitations {
		if previous.ID == record.ID || previous.TokenHash == record.TokenHash {
			return IssuedPasswordInvitation{}, fmt.Errorf("%w: invitation token or ID collision", ErrAccountInvalidID)
		}
	}
	for _, budget := range budgets {
		entry := store.abuseBudgets[budget.key]
		if entry.ExpiresUnix <= now.Unix() {
			entry = abuseBudgetRecord{Key: budget.key, ExpiresUnix: now.Add(time.Minute).Unix()}
		}
		entry.Attempts++
		store.abuseBudgets[budget.key] = entry
	}
	store.invitations[record.ID] = &record
	for _, previous := range replaceable {
		invalidatedAt := now
		previous.InvalidatedAt = &invalidatedAt
	}
	return IssuedPasswordInvitation{Invitation: record.metadata(now), Token: token}, nil
}

func passwordInvitationBudgets(tenantID, ownerID string) []abuseBudget {
	return []abuseBudget{
		{key: hashOpaque(passwordInvitationPurpose + "\x00owner\x00" + tenantID + "\x00" + ownerID), limit: 60},
		{key: hashOpaque(passwordInvitationPurpose + "\x00global"), limit: 1000},
	}
}

// GetPasswordInvitation returns owner-private metadata for one tenant-scoped record.
func (store *MemoryPasswordCredentialStore) GetPasswordInvitation(ctx context.Context, tenantID, invitationID string) (PasswordInvitation, error) {
	if err := ctx.Err(); err != nil {
		return PasswordInvitation{}, err
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	record := store.invitations[invitationID]
	if record == nil || record.TenantID != tenantID {
		return PasswordInvitation{}, ErrAccountNotFound
	}
	return record.metadata(store.now().UTC()), nil
}

// RecordPasswordInvitationDelivery saves a result without reissuing the token.
func (store *MemoryPasswordCredentialStore) RecordPasswordInvitationDelivery(ctx context.Context, tenantID, invitationID string, status PasswordInvitationDeliveryStatus, notificationID string) (PasswordInvitation, error) {
	if err := ctx.Err(); err != nil {
		return PasswordInvitation{}, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	record := store.invitations[invitationID]
	if record == nil || record.TenantID != tenantID {
		return PasswordInvitation{}, ErrAccountChallengeInvalid
	}
	if err := invitationDeliveryChange(*record, status, notificationID); err != nil {
		return PasswordInvitation{}, err
	}
	record.DeliveryStatus, record.NotificationID = status, notificationID
	return record.metadata(store.now().UTC()), nil
}

// ListPasswordInvitations returns the newest owner-private records for one tenant.
func (store *MemoryPasswordCredentialStore) ListPasswordInvitations(ctx context.Context, tenantID string, limit int) ([]PasswordInvitation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit < 1 || limit > maximumPasswordInvitationListLimit {
		return nil, ErrPasswordInvitationInvalid
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]PasswordInvitation, 0)
	for _, record := range store.invitations {
		if record.TenantID == tenantID {
			result = append(result, record.metadata(store.now().UTC()))
		}
	}
	sort.Slice(result, func(first, second int) bool {
		if result[first].CreatedAt.Equal(result[second].CreatedAt) {
			return result[first].ID > result[second].ID
		}
		return result[first].CreatedAt.After(result[second].CreatedAt)
	})
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

// PreviewPasswordInvitation returns the eligible recipient without consuming its invitation.
func (store *MemoryPasswordCredentialStore) PreviewPasswordInvitation(ctx context.Context, tenantID, token string, allowedUsers map[string]struct{}) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := store.reserveAuthenticationBudget(ctx, passwordInvitationPreviewOperation, tenantID, "", 60, 30); err != nil {
		return "", err
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	record, err := store.validPasswordInvitationLocked(tenantID, token, store.now().UTC())
	if err != nil {
		return "", err
	}
	if !isAllowedUser(record.Email, allowedUsers) || store.invitationAccountExistsLocked(tenantID, record.Email) {
		return "", ErrAccountChallengeInvalid
	}
	return record.Email, nil
}

// CompletePasswordInvitation consumes a link and creates its verified unmanaged account atomically.
func (store *MemoryPasswordCredentialStore) CompletePasswordInvitation(ctx context.Context, tenantID, token, password string, allowedUsers map[string]struct{}) (AccountProfile, error) {
	if err := ctx.Err(); err != nil {
		return AccountProfile{}, err
	}
	store.mu.RLock()
	_, preflightErr := store.validPasswordInvitationLocked(tenantID, token, store.now().UTC())
	store.mu.RUnlock()
	if err := store.reserveAuthenticationBudget(ctx, passwordInvitationAcceptanceOperation, tenantID, "", 60, 30); err != nil {
		return AccountProfile{}, err
	}
	if preflightErr != nil {
		return AccountProfile{}, preflightErr
	}
	passwordHash, err := store.passwordWork.hash(ctx, password)
	if err != nil {
		return AccountProfile{}, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().UTC()
	record, err := store.validPasswordInvitationLocked(tenantID, token, now)
	if err != nil {
		return AccountProfile{}, err
	}
	if !isAllowedUser(record.Email, allowedUsers) {
		return AccountProfile{}, ErrPasswordInvitationNotAllowed
	}
	store.ensureAccountMaps(tenantID)
	store.cleanupExpiredLocked(now.Unix())
	if store.invitationAccountExistsLocked(tenantID, record.Email) {
		return AccountProfile{}, ErrAccountExists
	}
	id, err := store.newOpaqueAccountIDLocked(tenantID)
	if err != nil {
		return AccountProfile{}, err
	}
	displayName := defaultDisplayName("", record.Email)
	account := &accountRecord{userID: id, accountID: id, userEmail: record.Email, displayName: displayName, state: accountStateActive, roles: []string{defaultUserRole}}
	store.accounts[tenantID][id] = account
	store.identities[tenantID][identityKey(accountProviderPassword, record.Email)] = accountIdentityRecord{accountID: id, provider: accountProviderPassword, providerID: record.Email}
	store.tenants[tenantID][record.Email] = passwordCredential{accountID: id, userEmail: record.Email, displayName: displayName, passwordHash: passwordHash, verified: true}
	record.AcceptedAt = &now
	for _, invitation := range store.invitations {
		if invitation.TenantID == tenantID && invitation.Email == record.Email {
			invitation.AccountID = id
		}
	}
	return profileFromAccount(account), nil
}

func (store *MemoryPasswordCredentialStore) validPasswordInvitationLocked(tenantID, token string, now time.Time) (*passwordInvitationRecord, error) {
	tokenHash := hashOpaque(strings.TrimSpace(token))
	for _, record := range store.invitations {
		if record.TenantID == tenantID && record.TokenHash == tokenHash && record.Purpose == passwordInvitationPurpose && record.AcceptedAt == nil && record.InvalidatedAt == nil && record.ExpiresAt.After(now) {
			return record, nil
		}
	}
	return nil, ErrAccountChallengeInvalid
}
