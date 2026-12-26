// Package invitationmodel defines the tenant owner's application invitation grant.
package invitationmodel

// Issuer identifies one tenant's application across credential rotations.
type Issuer struct {
	TenantID       string `gorm:"primaryKey"`
	AppID          string `gorm:"not null"`
	OwnerAccountID string `gorm:"not null"`
	ID             string `gorm:"not null;uniqueIndex"`
	Enabled        bool   `gorm:"not null"`
	Digest         string `gorm:"not null" json:"-"`
	Version        int64  `gorm:"not null"`
}

// TableName binds the grant to the independent application invitation issuer table.
func (Issuer) TableName() string { return "application_invitation_issuers" }
