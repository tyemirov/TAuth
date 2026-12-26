package databaseschema

import (
	"time"

	"gorm.io/gorm"
)

// Frozen copies for 202612200000_application_invitations. These models remain
// independent of later changes to the runtime issuer, invitation and attempt.
type frozenApplicationIssuer struct {
	TenantID       string `gorm:"primaryKey"`
	AppID          string `gorm:"not null"`
	OwnerAccountID string `gorm:"not null"`
	ID             string `gorm:"not null;uniqueIndex"`
	Enabled        bool   `gorm:"not null"`
	Digest         string `gorm:"not null"`
	Version        int64  `gorm:"not null"`
}

func (frozenApplicationIssuer) TableName() string { return "application_invitation_issuers" }

type frozenApplicationAttempt struct {
	TenantID       string    `gorm:"primaryKey"`
	IssuerID       string    `gorm:"primaryKey"`
	AttemptID      string    `gorm:"primaryKey"`
	InvitationID   string    `gorm:"not null;index"`
	ReleasedAt     time.Time `gorm:"not null"`
	ExpiresAt      time.Time `gorm:"not null"`
	DeliveryStatus string    `gorm:"not null"`
	NotificationID string    `gorm:"not null"`
}

func (frozenApplicationAttempt) TableName() string { return "application_invitation_attempts" }

type frozenInvitationRelease struct {
	DeliveryAttemptID string `gorm:"not null;default:''"`
	ReleasedAt        *time.Time
}

func (frozenInvitationRelease) TableName() string {
	return baselinePasswordInvitationRecord{}.TableName()
}

func addApplicationInvitations(tx *gorm.DB) error {
	migrator := tx.Migrator()
	if err := migrator.CreateTable(&frozenApplicationIssuer{}, &frozenApplicationAttempt{}); err != nil {
		return err
	}
	if err := migrator.AddColumn(&frozenInvitationRelease{}, "DeliveryAttemptID"); err != nil {
		return err
	}
	return migrator.AddColumn(&frozenInvitationRelease{}, "ReleasedAt")
}
