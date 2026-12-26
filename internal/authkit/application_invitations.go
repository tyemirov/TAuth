package authkit

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	applicationRegistrationPurpose = "application_invitation_registration"
	applicationInvitationPurpose   = "application_password_invitation"
	applicationRegistrationTTL     = 24 * time.Hour
	applicationRedemptionTTL       = 48 * time.Hour
)

// Attempt keys belong to the stable issuer, including after credential rotation.
// Keep outcomes for retries even when another link has replaced this one.
type applicationInvitationAttempt struct {
	TenantID       string                           `gorm:"primaryKey"`
	IssuerID       string                           `gorm:"primaryKey"`
	AttemptID      string                           `gorm:"primaryKey"`
	InvitationID   string                           `gorm:"not null;index"`
	ReleasedAt     time.Time                        `gorm:"not null"`
	ExpiresAt      time.Time                        `gorm:"not null"`
	DeliveryStatus PasswordInvitationDeliveryStatus `gorm:"not null"`
	NotificationID string                           `gorm:"not null"`
}

func (applicationInvitationAttempt) TableName() string { return "application_invitation_attempts" }

func applicationOwner(issuerID string) string { return "application:" + issuerID }

func applicationInvitations(tx *gorm.DB, tenantID, issuerID string) *gorm.DB {
	return tx.Model(&passwordInvitationRecord{}).Where(invitationTenant(tenantID)).
		Where(clause.Eq{Column: "owner_id", Value: applicationOwner(issuerID)}).
		Where(clause.IN{Column: "purpose", Values: []any{applicationRegistrationPurpose, applicationInvitationPurpose}})
}

func applicationInvitationByID(tx *gorm.DB, tenantID, issuerID, id string) (passwordInvitationRecord, error) {
	var record passwordInvitationRecord
	err := applicationInvitations(tx, tenantID, issuerID).Where(clause.Eq{Column: "id", Value: id}).Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return passwordInvitationRecord{}, ErrAccountNotFound
	}
	if err != nil {
		return passwordInvitationRecord{}, fmt.Errorf("application_invitation.get: %w", err)
	}
	return record, nil
}

// RegisterApplicationInvitation reserves a recipient in the caller's policy transaction.
// A registration cannot be redeemed. Only release issues a password challenge.
func RegisterApplicationInvitation(tx *gorm.DB, tenantID, issuerID, requestID, email string, allowed map[string]struct{}, now time.Time) (PasswordInvitation, error) {
	now = now.UTC()
	record, err := newPasswordInvitation(tenantID, applicationOwner(issuerID), requestID, email, now.Add(applicationRegistrationTTL), now)
	if err != nil || strings.TrimSpace(issuerID) == "" {
		return PasswordInvitation{}, ErrPasswordInvitationInvalid
	}
	if !isAllowedUser(record.Email, allowed) {
		return PasswordInvitation{}, ErrPasswordInvitationNotAllowed
	}
	if err := lockAccountCapacity(tx); err != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.lock: %w", err)
	}
	var previous passwordInvitationRecord
	err = applicationInvitations(tx, tenantID, issuerID).Where(clause.Eq{Column: "idempotency_key", Value: requestID}).Take(&previous).Error
	if err == nil {
		if previous.Email != record.Email {
			return PasswordInvitation{}, ErrPasswordInvitationConflict
		}
		if previous.Purpose != applicationRegistrationPurpose || previous.ExpiresAt.After(now) {
			if previous.AcceptedAt == nil {
				if err := invitationAccountConflict(tx, tenantID, previous.Email); err != nil {
					return PasswordInvitation{}, fmt.Errorf("application_invitation.replay: %w", err)
				}
			}
			return previous.metadata(now), nil
		}
		if err := admitPasswordInvitation(tx, previous, now); err != nil {
			return PasswordInvitation{}, fmt.Errorf("application_invitation.renew: %w", err)
		}
		previous.ExpiresAt = record.ExpiresAt
		if err := tx.Model(&previous).Update("expires_at", previous.ExpiresAt).Error; err != nil {
			return PasswordInvitation{}, fmt.Errorf("application_invitation.renew: %w", err)
		}
		return previous.metadata(now), nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.request: %w", err)
	}
	if err := admitPasswordInvitation(tx, record, now); err != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.admit: %w", err)
	}
	record.ID, err = newOpaqueAccountID()
	if err != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.id: %w", err)
	}
	record.Purpose = applicationRegistrationPurpose
	record.TokenHash = "registered:" + record.ID
	record.DeliveryStatus = PasswordInvitationDeliveryRegistered
	if err := tx.Create(&record).Error; err != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.register: %w", err)
	}
	result := record.metadata(now)
	result.Created = true
	return result, nil
}

// GetApplicationInvitation reads the current invitation or the original receipt
// for a replay. A historical attempt must never trigger lookup of a newer one.
func GetApplicationInvitation(tx *gorm.DB, tenantID, issuerID, id, attemptID string, now time.Time) (PasswordInvitation, error) {
	record, err := applicationInvitationByID(tx, tenantID, issuerID, id)
	if err != nil {
		return PasswordInvitation{}, err
	}
	if attemptID != "" && attemptID != record.AttemptID {
		attempt, found, err := findApplicationAttempt(tx, tenantID, issuerID, id, attemptID)
		if err != nil {
			return PasswordInvitation{}, err
		}
		if found {
			return attempt.metadata(record, now), nil
		}
	}
	return record.metadata(now), nil
}

func findApplicationAttempt(tx *gorm.DB, tenantID, issuerID, id, attemptID string) (applicationInvitationAttempt, bool, error) {
	attempt := applicationInvitationAttempt{TenantID: tenantID, IssuerID: issuerID, AttemptID: attemptID}
	err := tx.Take(&attempt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return attempt, false, nil
	}
	if err != nil {
		return attempt, false, fmt.Errorf("application_invitation.attempt: %w", err)
	}
	if attempt.InvitationID != id {
		return attempt, false, ErrPasswordInvitationConflict
	}
	return attempt, true, nil
}

func (attempt applicationInvitationAttempt) metadata(record passwordInvitationRecord, now time.Time) PasswordInvitation {
	if record.AttemptID != attempt.AttemptID {
		record.AcceptedAt = nil
	}
	record.AttemptID, record.ReleasedAt, record.ExpiresAt = attempt.AttemptID, &attempt.ReleasedAt, attempt.ExpiresAt
	record.DeliveryStatus, record.NotificationID = attempt.DeliveryStatus, attempt.NotificationID
	return record.metadata(now)
}

// ReleaseApplicationInvitation issues one dispatch token for a new attempt. The caller
// must commit its policy transaction before using the returned token to send email.
func ReleaseApplicationInvitation(tx *gorm.DB, tenantID, issuerID, id, attemptID string, allowed map[string]struct{}, now time.Time) (IssuedPasswordInvitation, error) {
	now = now.UTC()
	if strings.TrimSpace(attemptID) == "" || len(attemptID) > 256 {
		return IssuedPasswordInvitation{}, ErrPasswordInvitationInvalid
	}
	if err := lockAccountCapacity(tx); err != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("application_invitation.lock: %w", err)
	}
	record, err := applicationInvitationByID(tx, tenantID, issuerID, id)
	if err != nil {
		return IssuedPasswordInvitation{}, err
	}
	if !isAllowedUser(record.Email, allowed) {
		return IssuedPasswordInvitation{}, ErrPasswordInvitationNotAllowed
	}
	attempt, found, err := findApplicationAttempt(tx, tenantID, issuerID, id, attemptID)
	if err != nil {
		return IssuedPasswordInvitation{}, err
	}
	if found {
		return IssuedPasswordInvitation{Invitation: attempt.metadata(record, now)}, nil
	}
	if record.AcceptedAt != nil || record.InvalidatedAt != nil {
		return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
	}
	if record.Purpose == applicationRegistrationPurpose {
		if !record.ExpiresAt.After(now) {
			return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
		}
	} else if record.DeliveryStatus != PasswordInvitationDeliveryFailed && record.ExpiresAt.After(now) {
		return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
	}
	if err := admitPasswordInvitation(tx, record, now); err != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("application_invitation.release: %w", err)
	}
	token, digest, err := generateRefreshOpaque()
	if err != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("application_invitation.token: %w", err)
	}
	attempt.InvitationID, attempt.ReleasedAt, attempt.ExpiresAt = record.ID, now, now.Add(applicationRedemptionTTL)
	attempt.DeliveryStatus = PasswordInvitationDeliverySending
	if err := tx.Create(&attempt).Error; err != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("application_invitation.dispatch: %w", err)
	}
	result := tx.Model(&record).Where(clause.Eq{Column: "delivery_attempt_id", Value: record.AttemptID}).Updates(map[string]any{
		"purpose": applicationInvitationPurpose, "token_hash": digest, "delivery_attempt_id": attemptID,
		"released_at": now, "expires_at": attempt.ExpiresAt, "delivery_status": attempt.DeliveryStatus, "notification_id": "",
	})
	if result.Error != nil {
		return IssuedPasswordInvitation{}, fmt.Errorf("application_invitation.issue: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return IssuedPasswordInvitation{}, ErrPasswordInvitationConflict
	}
	return IssuedPasswordInvitation{Invitation: attempt.metadata(record, now), Token: token}, nil
}

// RecordApplicationDelivery records dispatch or reconciles the current attempt
// with the same Pingwin notification. A stale result cannot replace a newer outcome.
func RecordApplicationDelivery(tx *gorm.DB, tenantID, issuerID, id, attemptID string, status PasswordInvitationDeliveryStatus, notificationID string, now time.Time) (PasswordInvitation, error) {
	if err := lockAccountCapacity(tx); err != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.lock: %w", err)
	}
	record, err := applicationInvitationByID(tx, tenantID, issuerID, id)
	if err != nil {
		return PasswordInvitation{}, err
	}
	if record.AttemptID == "" || record.AttemptID != attemptID {
		return PasswordInvitation{}, ErrPasswordInvitationConflict
	}
	if status == PasswordInvitationDeliverySending || status == PasswordInvitationDeliveryRegistered {
		return PasswordInvitation{}, ErrPasswordInvitationInvalid
	}
	if record.DeliveryStatus == status && record.NotificationID == notificationID {
		return record.metadata(now), nil
	}
	if record.DeliveryStatus != PasswordInvitationDeliverySending &&
		(record.NotificationID == "" || record.NotificationID != notificationID ||
			(status != PasswordInvitationDeliverySent && status != PasswordInvitationDeliveryFailed)) {
		return PasswordInvitation{}, ErrPasswordInvitationConflict
	}
	if err := invitationDeliveryChange(record, status, notificationID); err != nil {
		return PasswordInvitation{}, err
	}
	changes := map[string]any{"delivery_status": status, "notification_id": notificationID}
	attempt := applicationInvitationAttempt{TenantID: tenantID, IssuerID: issuerID, AttemptID: attemptID}
	result := tx.Model(&attempt).Where(clause.Eq{Column: "invitation_id", Value: id}).Updates(changes)
	if result.Error != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.attempt_result: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return PasswordInvitation{}, ErrPasswordInvitationConflict
	}
	result = tx.Model(&record).Where(clause.Eq{Column: "delivery_attempt_id", Value: attemptID}).Updates(changes)
	if result.Error != nil {
		return PasswordInvitation{}, fmt.Errorf("application_invitation.result: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return PasswordInvitation{}, ErrPasswordInvitationConflict
	}
	record.DeliveryStatus, record.NotificationID = status, notificationID
	return record.metadata(now), nil
}
