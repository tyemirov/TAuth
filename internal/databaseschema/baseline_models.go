package databaseschema

import "time"

// The types in this file are a frozen copy of the v2.2.38 schema of the production database on
// December 9, 2026. The baseline schema migration makes or checks these tables. Do not change these
// types. Add a schema migration for each model change.
//
// baselineDeploymentMigration has no model in v2.2.38: the production database kept it from an
// earlier deployment tool. A later schema migration removes it.

// baselineDeploymentMigration is the orphaned deployment_migrations table.
type baselineDeploymentMigration struct {
	ID          string `gorm:"primaryKey"`
	PlanDigest  string
	KeyID       string
	CompletedAt time.Time
}

func (baselineDeploymentMigration) TableName() string { return deploymentMigrationsTable }

// baselineConsoleBootstrap is the controlplane.consoleBootstrap model of v2.2.38.
type baselineConsoleBootstrap struct {
	ID            string `gorm:"primaryKey"`
	Configuration []byte `gorm:"not null"`
	Digest        string `gorm:"not null"`
}

func (baselineConsoleBootstrap) TableName() string { return "console_bootstraps" }

// baselineAbuseBudgetLock is the authkit.abuseBudgetLock model of v2.2.38.
type baselineAbuseBudgetLock struct {
	ID int `gorm:"primaryKey"`
}

func (baselineAbuseBudgetLock) TableName() string { return "auth_abuse_budget_lock" }

// baselineAbuseBudgetRecord is the authkit.abuseBudgetRecord model of v2.2.38.
type baselineAbuseBudgetRecord struct {
	Key         string `gorm:"primaryKey"`
	Attempts    int    `gorm:"not null"`
	ExpiresUnix int64  `gorm:"index;not null"`
}

func (baselineAbuseBudgetRecord) TableName() string { return "auth_abuse_budgets" }

// baselineDatabaseAccountChallengeRecord is the authkit.databaseAccountChallengeRecord model of v2.2.38.
type baselineDatabaseAccountChallengeRecord struct {
	TenantID        string `gorm:"column:tenant_id;primaryKey"`
	TokenHash       string `gorm:"column:token_hash;primaryKey"`
	AccountID       string `gorm:"column:account_id;index;not null"`
	ChallengeKind   string `gorm:"column:challenge_kind;index;not null"`
	UserEmail       string `gorm:"column:user_email;not null"`
	UserDisplayName string `gorm:"column:user_display_name;not null"`
	UserAvatarURL   string `gorm:"column:user_avatar_url;not null"`
	PasswordHash    string `gorm:"column:password_hash;not null"`
	ExpiresUnix     int64  `gorm:"column:expires_unix;not null"`
	ConsumedAtUnix  int64  `gorm:"column:consumed_at_unix;not null;default:0"`
	CreatedAtUnix   int64  `gorm:"column:created_at_unix;not null"`
}

func (baselineDatabaseAccountChallengeRecord) TableName() string { return "account_challenges" }

// baselineDatabaseAccountErasure is the authkit.databaseAccountErasure model of v2.2.38.
type baselineDatabaseAccountErasure struct {
	AccountState     string `gorm:"not null;default:retained"`
	ProviderSnapshot bool   `gorm:"not null;default:false"`
	UserID           *string
	OperationID      string  `gorm:"primaryKey"`
	TenantID         string  `gorm:"uniqueIndex:idx_erasure_account;uniqueIndex:idx_erasure_status"`
	AccountID        *string `gorm:"uniqueIndex:idx_erasure_account"`
	StatusHash       string  `gorm:"uniqueIndex:idx_erasure_status;not null"`
	State            string  `gorm:"index;not null"`
	Reason           string  `gorm:"not null"`
	Phase            string  `gorm:"not null"`
	LeaseToken       string  `gorm:"not null"`
	LeaseUntilUnix   int64   `gorm:"not null"`
	NextAttemptUnix  int64   `gorm:"index;not null"`
	AttemptCount     int     `gorm:"not null"`
	CreatedUnix      int64   `gorm:"not null"`
	UpdatedUnix      int64   `gorm:"not null"`
	ExpiresUnix      int64   `gorm:"index;not null"`
}

func (baselineDatabaseAccountErasure) TableName() string { return "account_erasures" }

// baselineDatabaseAccountIdentityRecord is the authkit.databaseAccountIdentityRecord model of v2.2.38.
type baselineDatabaseAccountIdentityRecord struct {
	TenantID        string `gorm:"column:tenant_id;primaryKey"`
	Provider        string `gorm:"column:provider;primaryKey"`
	ProviderID      string `gorm:"column:provider_id;primaryKey"`
	VerifiedEmail   string `gorm:"column:verified_email;not null;default:''"`
	AccountID       string `gorm:"column:account_id;index;not null"`
	CreatedAtUnix   int64  `gorm:"column:created_at_unix;not null"`
	LastUpdatedUnix int64  `gorm:"column:last_updated_unix;not null"`
}

func (baselineDatabaseAccountIdentityRecord) TableName() string { return "account_identities" }

// baselineDatabaseAccountRecord is the authkit.databaseAccountRecord model of v2.2.38.
type baselineDatabaseAccountRecord struct {
	UserID              string  `gorm:"column:user_id;not null;uniqueIndex:idx_account_public_subject"`
	TenantID            string  `gorm:"column:tenant_id;primaryKey;uniqueIndex:idx_account_public_subject"`
	AccountID           string  `gorm:"column:account_id;primaryKey"`
	UserEmail           string  `gorm:"column:user_email;not null"`
	UserDisplayName     string  `gorm:"column:user_display_name;not null"`
	DisplayNameOverride *string `gorm:"column:display_name_override"`
	UserAvatarURL       string  `gorm:"column:user_avatar_url;not null"`
	AccountState        string  `gorm:"column:account_state;not null"`
	UserRoles           string  `gorm:"column:user_roles;not null"`
	CreatedAtUnix       int64   `gorm:"column:created_at_unix;not null"`
	LastUpdatedUnix     int64   `gorm:"column:last_updated_unix;not null"`
}

func (baselineDatabaseAccountRecord) TableName() string { return "accounts" }

// baselineDatabaseAppleErasureSubject is the authkit.databaseAppleErasureSubject model of v2.2.38.
type baselineDatabaseAppleErasureSubject struct {
	OperationID string `gorm:"primaryKey"`
	TenantID    string `gorm:"index;not null"`
	SubjectHash string `gorm:"primaryKey;index"`
}

func (baselineDatabaseAppleErasureSubject) TableName() string { return "apple_erasure_subjects" }

// baselineDatabaseAppleEventReceipt is the authkit.databaseAppleEventReceipt model of v2.2.38.
type baselineDatabaseAppleEventReceipt struct {
	TenantID     string `gorm:"primaryKey"`
	EventID      string `gorm:"primaryKey"`
	ReceivedUnix int64  `gorm:"not null"`
	Outcome      string `gorm:"not null"`
}

func (baselineDatabaseAppleEventReceipt) TableName() string { return "apple_event_receipts" }

// baselineDatabaseAppleGrant is the authkit.databaseAppleGrant model of v2.2.38.
type baselineDatabaseAppleGrant struct {
	TenantID    string `gorm:"primaryKey"`
	AccountID   string `gorm:"primaryKey"`
	Audience    string `gorm:"primaryKey"`
	SubjectHash string `gorm:"primaryKey"`
	Ciphertext  []byte `gorm:"not null"`
}

func (baselineDatabaseAppleGrant) TableName() string { return "apple_grants" }

// baselineDatabaseErasureProvider is the authkit.databaseErasureProvider model of v2.2.38.
type baselineDatabaseErasureProvider struct {
	OperationID string `gorm:"primaryKey"`
	Provider    string `gorm:"primaryKey"`
	TenantID    string `gorm:"index;not null"`
	SubjectHash string `gorm:"index;not null"`
	State       string `gorm:"not null"`
	Ciphertext  []byte
}

func (baselineDatabaseErasureProvider) TableName() string { return "account_erasure_providers" }

// baselineDatabaseGitHubCredential is the authkit.databaseGitHubCredential model of v2.2.38.
type baselineDatabaseGitHubCredential struct {
	TenantID   string `gorm:"primaryKey"`
	UserID     string `gorm:"primaryKey"`
	Ciphertext []byte `gorm:"not null"`
}

func (baselineDatabaseGitHubCredential) TableName() string { return "github_credentials" }

// baselineGithubTransaction is the authkit.githubTransaction model of v2.2.38.
type baselineGithubTransaction struct {
	StateHash     string `gorm:"primaryKey"`
	BrowserHash   string
	TenantID      string
	ClientID      string
	RedirectURI   string
	Verifier      string
	CreatedAtUnix int64
	ExpiresAtUnix int64 `gorm:"index"`
	Operation     string
	AccountID     string
	OAuthRequest  string
	ReturnTo      string
	PopupOrigin   string
	Correlation   string
}

func (baselineGithubTransaction) TableName() string { return "github_login_transactions" }

// baselineNonceRecord is the authkit.nonceRecord model of v2.2.38.
type baselineNonceRecord struct {
	TenantID     string `gorm:"column:tenant_id;primaryKey"`
	TokenHash    string `gorm:"column:token_hash;primaryKey"`
	ExpiresUnix  int64  `gorm:"column:expires_unix;not null"`
	IssuedAtUnix int64  `gorm:"column:issued_at_unix;not null"`
}

func (baselineNonceRecord) TableName() string { return "nonce_tokens" }

// baselinePasswordCredentialRecord is the authkit.passwordCredentialRecord model of v2.2.38.
type baselinePasswordCredentialRecord struct {
	TenantID        string `gorm:"column:tenant_id;primaryKey"`
	UserEmail       string `gorm:"column:user_email;primaryKey"`
	UserID          string `gorm:"column:user_id;index;not null"`
	AccountID       string `gorm:"column:account_id;index"`
	UserDisplayName string `gorm:"column:user_display_name;not null"`
	UserAvatarURL   string `gorm:"column:user_avatar_url;not null"`
	PasswordHash    string `gorm:"column:password_hash;not null"`
	EmailVerified   bool   `gorm:"column:email_verified;not null;default:true"`
	ManagedByConfig bool   `gorm:"column:managed_by_config;not null;default:true"`
	CreatedAtUnix   int64  `gorm:"column:created_at_unix;not null"`
	LastUpdatedUnix int64  `gorm:"column:last_updated_unix;not null"`
}

func (baselinePasswordCredentialRecord) TableName() string { return "password_credentials" }

// baselinePasswordFailureRecord is the authkit.passwordFailureRecord model of v2.2.38.
type baselinePasswordFailureRecord struct {
	Key                 string `gorm:"primaryKey"`
	Failures            int    `gorm:"not null"`
	Ticket              string `gorm:"not null"`
	NextAllowedUnixNano int64  `gorm:"not null"`
	ExpiresUnixNano     int64  `gorm:"index;not null"`
}

func (baselinePasswordFailureRecord) TableName() string { return "auth_password_failures" }

// baselinePasswordInvitationRecord is the authkit.passwordInvitationRecord model of v2.2.38.
type baselinePasswordInvitationRecord struct {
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
	DeliveryStatus string `gorm:"not null"`
	NotificationID string `gorm:"not null"`
}

func (baselinePasswordInvitationRecord) TableName() string { return "password_invitations" }

// baselineRefreshTokenRecord is the authkit.refreshTokenRecord model of v2.2.38.
type baselineRefreshTokenRecord struct {
	TokenID         string `gorm:"column:token_id;primaryKey"`
	TenantID        string `gorm:"column:tenant_id;index;not null"`
	UserID          string `gorm:"column:user_id;index;not null"`
	TokenHash       string `gorm:"column:token_hash;uniqueIndex;not null"`
	ExpiresUnix     int64  `gorm:"column:expires_unix;index;index:idx_refresh_root_expiry,priority:2;not null"`
	RevokedAtUnix   int64  `gorm:"column:revoked_at_unix;not null;default:0"`
	PreviousTokenID string `gorm:"column:previous_token_id;index:idx_refresh_root_expiry,priority:1;not null;default:''"`
	RootTokenID     string `gorm:"column:root_token_id;index:idx_refresh_family;not null"`
	IssuedAtUnix    int64  `gorm:"column:issued_at_unix;not null"`
}

func (baselineRefreshTokenRecord) TableName() string { return "refresh_tokens" }

// baselineTransientCapacityLock is the authkit.transientCapacityLock model of v2.2.38.
type baselineTransientCapacityLock struct {
	Category string `gorm:"primaryKey"`
}

func (baselineTransientCapacityLock) TableName() string { return "auth_transient_capacity_locks" }

// baselineUserProfileRecord is the authkit.userProfileRecord model of v2.2.38.
type baselineUserProfileRecord struct {
	TenantID        string `gorm:"column:tenant_id;primaryKey"`
	UserID          string `gorm:"column:user_id;primaryKey"`
	UserEmail       string `gorm:"column:user_email;not null"`
	UserDisplayName string `gorm:"column:user_display_name;not null"`
	UserAvatarURL   string `gorm:"column:user_avatar_url;not null"`
	UserRoles       string `gorm:"column:user_roles;not null"`
	CreatedAtUnix   int64  `gorm:"column:created_at_unix;not null"`
	LastUpdatedUnix int64  `gorm:"column:last_updated_unix;not null"`
}

func (baselineUserProfileRecord) TableName() string { return "user_profiles" }

// baselineOwner is the controlplane.Owner model of v2.2.38.
type baselineOwner struct {
	ID           string `gorm:"primaryKey"`
	DisplayName  string `gorm:"not null"`
	ContactEmail string `gorm:"not null"`
	State        string `gorm:"not null"`
	CreatedAt    time.Time
}

func (baselineOwner) TableName() string { return "owner_accounts" }

// baselineAccountAuditEvent is the controlplane.accountAuditEvent model of v2.2.38.
type baselineAccountAuditEvent struct {
	ID             string `gorm:"primaryKey"`
	ActorAccountID string `gorm:"not null"`
	TenantID       *string
	Operation      string `gorm:"not null"`
	Revision       *int64
	Result         string                `gorm:"not null"`
	CreatedAt      time.Time             `gorm:"not null"`
	Actor          *baselineOwner        `gorm:"foreignKey:ActorAccountID;references:ID;constraint:OnDelete:RESTRICT"`
	Tenant         *baselineTenantRecord `gorm:"foreignKey:TenantID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (baselineAccountAuditEvent) TableName() string { return "tenant_audit_events" }

// baselineActivation is the controlplane.activation model of v2.2.38.
type baselineActivation struct {
	ID        string    `gorm:"primaryKey"`
	TenantID  string    `gorm:"not null"`
	Revision  int64     `gorm:"not null"`
	State     string    `gorm:"not null"`
	ErrorCode string    `gorm:"not null"`
	CreatedAt time.Time `gorm:"not null"`
}

func (baselineActivation) TableName() string { return "tenant_activations" }

// baselineAppRecord is the controlplane.appRecord model of v2.2.38.
type baselineAppRecord struct {
	ID             string         `gorm:"primaryKey;uniqueIndex:idx_apps_owner,priority:1"`
	OwnerAccountID string         `gorm:"not null;uniqueIndex:idx_apps_owner,priority:2"`
	Name           string         `gorm:"not null"`
	Version        int64          `gorm:"not null;default:1"`
	Owner          *baselineOwner `gorm:"foreignKey:OwnerAccountID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (baselineAppRecord) TableName() string { return "apps" }

// baselineConfigurationRecord is the controlplane.configurationRecord model of v2.2.38.
type baselineConfigurationRecord struct {
	TenantID            string                     `gorm:"primaryKey;not null"`
	Revision            int64                      `gorm:"primaryKey;autoIncrement:false;not null"`
	Configuration       string                     `gorm:"not null"`
	APIBaseURL          string                     `gorm:"not null;default:''"`
	LocalDevelopment    bool                       `gorm:"not null;default:false"`
	OperatorIntegration bool                       `gorm:"not null;default:false"`
	Tenant              *baselineTenantRecord      `gorm:"foreignKey:TenantID;references:ID;constraint:OnDelete:RESTRICT"`
	Origins             []baselineOriginRecord     `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision;constraint:OnDelete:RESTRICT"`
	OriginProofs        []baselineOriginProof      `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	Activations         []baselineActivation       `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	Reauthentications   []baselineReauthentication `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	KeyExports          []baselineKeyExport        `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	SetupChecks         []baselineSetupCheck       `gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
}

func (baselineConfigurationRecord) TableName() string { return "tenant_configurations" }

// baselineKeyExport is the controlplane.keyExport model of v2.2.38.
type baselineKeyExport struct {
	ID                 string                    `gorm:"primaryKey"`
	TenantID           string                    `gorm:"not null"`
	OwnerAccountID     string                    `gorm:"not null"`
	ReauthenticationID string                    `gorm:"not null;uniqueIndex"`
	Revision           int64                     `gorm:"not null"`
	CreatedAt          time.Time                 `gorm:"not null"`
	Owner              *baselineOwner            `gorm:"foreignKey:OwnerAccountID;references:ID"`
	Reauthentication   *baselineReauthentication `gorm:"foreignKey:ReauthenticationID;references:ID"`
}

func (baselineKeyExport) TableName() string { return "tenant_key_exports" }

// baselineOriginProof is the controlplane.originProof model of v2.2.38.
type baselineOriginProof struct {
	ID         string    `gorm:"primaryKey"`
	TenantID   string    `gorm:"not null"`
	Revision   int64     `gorm:"not null"`
	Hostname   string    `gorm:"not null"`
	Name       string    `gorm:"not null"`
	Value      string    `gorm:"not null"`
	State      string    `gorm:"not null"`
	ExpiresAt  time.Time `gorm:"not null"`
	VerifiedAt *time.Time
}

func (baselineOriginProof) TableName() string { return "tenant_origin_proofs" }

// baselineOriginRecord is the controlplane.originRecord model of v2.2.38.
type baselineOriginRecord struct {
	TenantID   string `gorm:"primaryKey;not null"`
	Revision   int64  `gorm:"primaryKey;autoIncrement:false;not null"`
	Origin     string `gorm:"primaryKey;not null"`
	Provenance string `gorm:"not null"`
}

func (baselineOriginRecord) TableName() string { return "tenant_origins" }

// baselineOriginVerification is the controlplane.originVerification model of v2.2.38.
type baselineOriginVerification struct {
	ID        string                `gorm:"primaryKey"`
	TenantID  string                `gorm:"not null"`
	ProofID   string                `gorm:"not null"`
	State     string                `gorm:"not null"`
	CreatedAt time.Time             `gorm:"not null"`
	Tenant    *baselineTenantRecord `gorm:"foreignKey:TenantID;references:ID"`
	Proof     *baselineOriginProof  `gorm:"foreignKey:ProofID;references:ID"`
}

func (baselineOriginVerification) TableName() string { return "tenant_origin_verifications" }

// baselineOwnerBinding is the controlplane.ownerBinding model of v2.2.38.
type baselineOwnerBinding struct {
	Issuer          string        `gorm:"primaryKey"`
	ConsoleTenantID string        `gorm:"primaryKey"`
	Subject         string        `gorm:"primaryKey"`
	OwnerAccountID  string        `gorm:"not null;uniqueIndex"`
	Owner           baselineOwner `gorm:"foreignKey:OwnerAccountID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (baselineOwnerBinding) TableName() string { return "owner_login_bindings" }

// baselineProvisioningBinding is the controlplane.provisioningBinding model of v2.2.38.
type baselineProvisioningBinding struct {
	TenantID          string                `gorm:"primaryKey"`
	ContributionOwner string                `gorm:"not null;uniqueIndex:idx_provisioning_contribution,priority:1"`
	ContributionID    string                `gorm:"not null;uniqueIndex:idx_provisioning_contribution,priority:2"`
	Generation        int64                 `gorm:"not null"`
	Revision          int64                 `gorm:"not null"`
	Digest            string                `gorm:"not null"`
	Tenant            *baselineTenantRecord `gorm:"foreignKey:TenantID;references:ID"`
}

func (baselineProvisioningBinding) TableName() string { return "provisioning_bindings" }

// baselineProvisioningCredential is the controlplane.provisioningCredential model of v2.2.38.
type baselineProvisioningCredential struct {
	AppID          string    `gorm:"not null"`
	Name           string    `gorm:"not null"`
	Operations     string    `gorm:"not null"`
	TenantIDs      string    `gorm:"not null"`
	AllowCreate    bool      `gorm:"not null"`
	ID             string    `gorm:"primaryKey"`
	OwnerAccountID string    `gorm:"not null"`
	Digest         string    `gorm:"not null;uniqueIndex"`
	CreatedAt      time.Time `gorm:"not null"`
	RevokedAt      *time.Time
	Owner          *baselineOwner     `gorm:"foreignKey:OwnerAccountID;references:ID"`
	App            *baselineAppRecord `gorm:"foreignKey:AppID,OwnerAccountID;references:ID,OwnerAccountID;constraint:OnDelete:RESTRICT"`
}

func (baselineProvisioningCredential) TableName() string { return "provisioning_credentials" }

// baselineReauthentication is the controlplane.reauthentication model of v2.2.38.
type baselineReauthentication struct {
	ID             string    `gorm:"primaryKey"`
	TenantID       string    `gorm:"not null"`
	OwnerAccountID string    `gorm:"not null"`
	Revision       int64     `gorm:"not null"`
	Operation      string    `gorm:"not null"`
	Nonce          string    `gorm:"not null;uniqueIndex"`
	CreatedAt      time.Time `gorm:"not null"`
	ExpiresAt      time.Time `gorm:"not null"`
	ConsumedAt     *time.Time
	Owner          *baselineOwner `gorm:"foreignKey:OwnerAccountID;references:ID"`
}

func (baselineReauthentication) TableName() string { return "tenant_reauthentications" }

// baselineReceiptRecord is the controlplane.receiptRecord model of v2.2.38.
type baselineReceiptRecord struct {
	OwnerAccountID string         `gorm:"primaryKey;not null"`
	Path           string         `gorm:"primaryKey;not null"`
	Key            string         `gorm:"primaryKey;not null"`
	Digest         string         `gorm:"not null"`
	Response       string         `gorm:"not null"`
	Status         int            `gorm:"not null"`
	Location       string         `gorm:"not null"`
	Owner          *baselineOwner `gorm:"foreignKey:OwnerAccountID;references:ID"`
}

func (baselineReceiptRecord) TableName() string { return "management_receipts" }

// baselineSecretRecord is the controlplane.secretRecord model of v2.2.38.
type baselineSecretRecord struct {
	TenantID        string                `gorm:"primaryKey;not null"`
	ID              string                `gorm:"primaryKey;not null"`
	Purpose         string                `gorm:"not null"`
	EncryptedValue  []byte                `gorm:"not null"`
	EncryptionKeyID string                `gorm:"not null"`
	Tenant          *baselineTenantRecord `gorm:"foreignKey:TenantID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (baselineSecretRecord) TableName() string { return "tenant_secrets" }

// baselineSetupCheck is the controlplane.setupCheck model of v2.2.38.
type baselineSetupCheck struct {
	ID        string    `gorm:"primaryKey"`
	TenantID  string    `gorm:"not null"`
	Revision  int64     `gorm:"not null"`
	State     string    `gorm:"not null"`
	CreatedAt time.Time `gorm:"not null"`
	Evidence  string    `gorm:"not null"`
}

func (baselineSetupCheck) TableName() string { return "tenant_setup_checks" }

// baselineTenantRecord is the controlplane.tenantRecord model of v2.2.38.
type baselineTenantRecord struct {
	AppID             string `gorm:"not null"`
	ID                string `gorm:"primaryKey"`
	OwnerAccountID    string `gorm:"not null"`
	Name              string `gorm:"not null"`
	Environment       string `gorm:"not null;default:''"`
	Version           int64  `gorm:"not null;default:1"`
	State             string `gorm:"not null"`
	ActiveRevision    *int64
	SuspensionPending bool               `gorm:"not null;default:false"`
	Owner             *baselineOwner     `gorm:"foreignKey:OwnerAccountID;references:ID;constraint:OnDelete:RESTRICT"`
	App               *baselineAppRecord `gorm:"foreignKey:AppID,OwnerAccountID;references:ID,OwnerAccountID;constraint:OnDelete:RESTRICT"`
}

func (baselineTenantRecord) TableName() string { return "tenants" }

// baselineDatabaseAuthorizationCode is the oauthserver.databaseAuthorizationCode model of v2.2.38.
type baselineDatabaseAuthorizationCode struct {
	DisclosurePolicy string `gorm:"column:disclosure_policy;not null;default:''"`
	CodeHash         string `gorm:"column:code_hash;primaryKey"`
	ConsentID        string `gorm:"column:consent_id;index;not null"`
	TenantID         string `gorm:"column:tenant_id;index;not null"`
	UserID           string `gorm:"column:user_id;index;not null"`
	ClientID         string `gorm:"column:client_id;index;not null"`
	RedirectURI      string `gorm:"column:redirect_uri;not null"`
	Resource         string `gorm:"column:resource;index;not null"`
	Scope            string `gorm:"column:scope;not null"`
	CodeChallenge    string `gorm:"column:code_challenge;not null"`
	ExpiresAtUnix    int64  `gorm:"column:expires_at_unix;index;not null"`
	ConsumedAtUnix   int64  `gorm:"column:consumed_at_unix;not null;default:0"`
}

func (baselineDatabaseAuthorizationCode) TableName() string { return "oauth_authorization_codes" }

// baselineDatabaseAuthorizationRequest is the oauthserver.databaseAuthorizationRequest model of v2.2.38.
type baselineDatabaseAuthorizationRequest struct {
	DisclosurePolicy string `gorm:"column:disclosure_policy;not null;default:''"`
	RequestHash      string `gorm:"column:request_hash;primaryKey"`
	TenantID         string `gorm:"column:tenant_id;index;not null"`
	ClientID         string `gorm:"column:client_id;index;not null"`
	ClientName       string `gorm:"column:client_name;not null"`
	ClientSource     string `gorm:"column:client_source;not null"`
	RedirectURI      string `gorm:"column:redirect_uri;not null"`
	RedirectHost     string `gorm:"column:redirect_host;not null"`
	Resource         string `gorm:"column:resource;index;not null"`
	ResourceName     string `gorm:"column:resource_name;not null"`
	Scope            string `gorm:"column:scope;not null"`
	State            string `gorm:"column:state;not null"`
	CodeChallenge    string `gorm:"column:code_challenge;not null"`
	CreatedAtUnix    int64  `gorm:"column:created_at_unix;not null"`
	ExpiresAtUnix    int64  `gorm:"column:expires_at_unix;index;not null"`
}

func (baselineDatabaseAuthorizationRequest) TableName() string { return "oauth_authorization_requests" }

// baselineDatabaseCapacityLock is the oauthserver.databaseCapacityLock model of v2.2.38.
type baselineDatabaseCapacityLock struct {
	ID int `gorm:"primaryKey"`
}

func (baselineDatabaseCapacityLock) TableName() string { return "oauth_capacity_lock" }

// baselineDatabaseConsent is the oauthserver.databaseConsent model of v2.2.38.
type baselineDatabaseConsent struct {
	DisclosurePolicy string `gorm:"column:disclosure_policy;not null;default:''"`
	ID               string `gorm:"column:consent_id;primaryKey"`
	TenantID         string `gorm:"column:tenant_id;index:idx_oauth_consent_grant,priority:1;not null"`
	UserID           string `gorm:"column:user_id;index:idx_oauth_consent_grant,priority:2;not null"`
	ClientID         string `gorm:"column:client_id;index:idx_oauth_consent_grant,priority:3;not null"`
	Resource         string `gorm:"column:resource;index:idx_oauth_consent_grant,priority:4;not null"`
	Scope            string `gorm:"column:scope;index:idx_oauth_consent_grant,priority:5;not null"`
	CreatedAtUnix    int64  `gorm:"column:created_at_unix;not null"`
	ExpiresAtUnix    int64  `gorm:"column:expires_at_unix;index;not null"`
	RevokedAtUnix    int64  `gorm:"column:revoked_at_unix;not null;default:0"`
}

func (baselineDatabaseConsent) TableName() string { return "oauth_consents" }

// baselineDatabaseOAuthRefreshToken is the oauthserver.databaseOAuthRefreshToken model of v2.2.38.
type baselineDatabaseOAuthRefreshToken struct {
	DisclosurePolicy string `gorm:"column:disclosure_policy;not null;default:''"`
	TokenHash        string `gorm:"column:token_hash;primaryKey"`
	ConsentID        string `gorm:"column:consent_id;index;not null"`
	FamilyID         string `gorm:"column:family_id;index;not null"`
	TenantID         string `gorm:"column:tenant_id;index;not null"`
	UserID           string `gorm:"column:user_id;index;not null"`
	ClientID         string `gorm:"column:client_id;index;not null"`
	Resource         string `gorm:"column:resource;index;not null"`
	Scope            string `gorm:"column:scope;not null"`
	ExpiresAtUnix    int64  `gorm:"column:expires_at_unix;index;not null"`
	Status           string `gorm:"column:status;index;not null"`
	IssuedAtUnix     int64  `gorm:"column:issued_at_unix;not null"`
	RotatedAtUnix    int64  `gorm:"column:rotated_at_unix;not null;default:0"`
	RevokedAtUnix    int64  `gorm:"column:revoked_at_unix;not null;default:0"`
}

func (baselineDatabaseOAuthRefreshToken) TableName() string { return "oauth_refresh_tokens" }

// baselineReceipt is the migrations.Receipt model of v2.2.38.
type baselineReceipt struct {
	ID             string `gorm:"primaryKey"`
	SourceDigest   string `gorm:"not null;uniqueIndex"`
	OwnerAccountID string `gorm:"not null"`
	TenantIDs      string `gorm:"not null"`
	CompletedAt    time.Time
}

func (baselineReceipt) TableName() string { return "tenant_imports" }
