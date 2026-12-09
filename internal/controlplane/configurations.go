package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const configurationPurpose = "configuration"

type tenantRecord struct {
	AppID             string     `json:"app_id" gorm:"not null"`
	ID                string     `json:"id" gorm:"primaryKey"`
	OwnerAccountID    string     `json:"-" gorm:"not null"`
	Name              string     `json:"name" gorm:"not null"`
	Environment       string     `json:"environment" gorm:"not null;default:''"`
	Version           int64      `json:"version" gorm:"not null;default:1"`
	State             string     `json:"state" gorm:"not null"`
	ActiveRevision    *int64     `json:"active_revision"`
	SuspensionPending bool       `json:"-" gorm:"not null;default:false"`
	Owner             *Owner     `json:"-" gorm:"foreignKey:OwnerAccountID;references:ID;constraint:OnDelete:RESTRICT"`
	App               *appRecord `json:"-" gorm:"foreignKey:AppID,OwnerAccountID;references:ID,OwnerAccountID;constraint:OnDelete:RESTRICT"`
}

func (tenantRecord) TableName() string { return "tenants" }

type configurationRecord struct {
	TenantID            string        `gorm:"primaryKey;not null"`
	Revision            int64         `gorm:"primaryKey;autoIncrement:false;not null"`
	Configuration       string        `gorm:"not null"`
	APIBaseURL          string        `gorm:"not null;default:''"`
	LocalDevelopment    bool          `gorm:"not null;default:false"`
	OperatorIntegration bool          `gorm:"not null;default:false"`
	Tenant              *tenantRecord `json:"-" gorm:"foreignKey:TenantID;references:ID;constraint:OnDelete:RESTRICT"`
	// GORM reads a reference from a child that names the parent's key fields as has-one, so the
	// parent declares the references to a configuration revision.
	Origins           []originRecord     `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision;constraint:OnDelete:RESTRICT"`
	OriginProofs      []originProof      `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	Activations       []activation       `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	Reauthentications []reauthentication `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	KeyExports        []keyExport        `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
	SetupChecks       []setupCheck       `json:"-" gorm:"foreignKey:TenantID,Revision;references:TenantID,Revision"`
}

func (configurationRecord) TableName() string { return "tenant_configurations" }

const tenantTable = "tenants"

// activeConfigurationSource joins each configuration to the tenant whose active revision it is.
func activeConfigurationSource() clause.From {
	return clause.From{Joins: []clause.Join{{
		Type:  clause.InnerJoin,
		Table: clause.Table{Name: tenantTable},
		ON: clause.Where{Exprs: []clause.Expression{
			clause.Eq{Column: clause.Column{Table: tenantTable, Name: "id"}, Value: clause.Column{Table: clause.CurrentTable, Name: "tenant_id"}},
			clause.Eq{Column: clause.Column{Table: tenantTable, Name: "active_revision"}, Value: clause.Column{Table: clause.CurrentTable, Name: "revision"}},
		}},
	}}}
}

type originRecord struct {
	TenantID   string `gorm:"primaryKey;not null"`
	Revision   int64  `gorm:"primaryKey;autoIncrement:false;not null"`
	Origin     string `gorm:"primaryKey;not null"`
	Provenance string `gorm:"not null"`
}

func (originRecord) TableName() string { return "tenant_origins" }

func (store *Store) requireNoExplicitDraft(ctx context.Context, tenant tenantRecord, revision int64) error {
	var activeRevision int64
	if tenant.ActiveRevision != nil {
		activeRevision = *tenant.ActiveRevision
	}
	if activeRevision == revision {
		return nil
	}
	var pending auditEvent
	err := store.db.WithContext(ctx).
		Where(clause.Eq{Column: "tenant_id", Value: tenant.ID}).
		Where(clause.Gt{Column: "revision", Value: activeRevision}).
		Where(clause.Lte{Column: "revision", Value: revision}).
		Where(clause.IN{Column: "operation", Values: []any{providerConfigurationOperation, provisioningConfigurationOperation}}).
		Order(clause.OrderByColumn{Column: clause.Column{Name: "revision"}, Desc: true}).
		Take(&pending).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("management.read_pending_configuration tenant=%s: %w", tenant.ID, err)
	}
	if pending.Operation == provisioningConfigurationOperation {
		return failure(409, "configuration_provisioning_pending")
	}
	return failure(409, "configuration_draft_conflict")
}

type configurationReference struct {
	SecretID string `json:"secret_id"`
}

func (store *Store) saveConfiguration(ctx context.Context, file tenants.FileTenant, revision int64, provenance string) error {
	secretID := fmt.Sprintf("configuration-%d", revision)
	ref, err := NewSecretReference(file.ID, secretID, configurationPurpose)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(file)
	if err != nil {
		return err
	}
	if err := store.SaveSecret(ctx, ref, encoded); err != nil {
		return err
	}
	reference, err := json.Marshal(configurationReference{SecretID: secretID})
	if err != nil {
		return err
	}
	if err := store.db.WithContext(ctx).Create(&configurationRecord{TenantID: file.ID, Revision: revision, Configuration: string(reference)}).Error; err != nil {
		return err
	}
	for _, origin := range file.TenantOrigins {
		if err := store.db.WithContext(ctx).Create(&originRecord{TenantID: file.ID, Revision: revision, Origin: origin, Provenance: provenance}).Error; err != nil {
			return err
		}
	}
	return nil
}

// ApplicationTenants returns only committed active database revisions.
func (store *Store) ApplicationTenants(ctx context.Context) (tenants.FileDocument, error) {
	var records []configurationRecord
	err := store.db.WithContext(ctx).
		Clauses(activeConfigurationSource()).
		Where(clause.Eq{Column: clause.Column{Table: tenantTable, Name: "state"}, Value: "active"}).
		Order(clause.OrderByColumn{Column: clause.Column{Table: clause.CurrentTable, Name: "tenant_id"}}).
		Find(&records).Error
	if err != nil {
		return tenants.FileDocument{}, fmt.Errorf("management.read_active_configurations: %w", err)
	}
	document := tenants.FileDocument{Tenants: make([]tenants.FileTenant, 0, len(records))}
	for _, record := range records {
		var reference configurationReference
		if err := json.Unmarshal([]byte(record.Configuration), &reference); err != nil {
			return document, fmt.Errorf("management.decode_configuration_reference: %w", err)
		}
		ref, err := NewSecretReference(record.TenantID, reference.SecretID, configurationPurpose)
		if err != nil {
			return document, err
		}
		encoded, err := store.LoadSecret(ctx, ref)
		if err != nil {
			return document, err
		}
		var file tenants.FileTenant
		if err := json.Unmarshal(encoded, &file); err != nil {
			return document, fmt.Errorf("management.decode_configuration: %w", err)
		}
		if file.ID != record.TenantID {
			return document, errors.New("management.configuration_tenant_mismatch")
		}
		document.Tenants = append(document.Tenants, file)
	}
	return document, nil
}

// RuntimeTenants validates the complete active snapshot from persistent storage.
func (store *Store) RuntimeTenants(ctx context.Context) (tenants.Config, error) {
	document, err := store.ApplicationTenants(ctx)
	if err != nil {
		return tenants.Config{}, err
	}
	console, err := store.Console(ctx)
	if err != nil {
		return tenants.Config{}, err
	}
	document.Tenants = append(document.Tenants, console)
	return tenants.LoadResolvedConfig(document)
}
