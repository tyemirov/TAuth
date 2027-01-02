package controlplane

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tyemirov/tauth/internal/authkit"
	"github.com/tyemirov/tauth/internal/invitationmodel"
	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ConsoleTenantID = tenants.ConsoleTenantID

// Owner is the public owner account representation.
type Owner struct {
	Administrator bool      `json:"administrator" gorm:"-"`
	ID            string    `json:"id" gorm:"primaryKey"`
	DisplayName   string    `json:"display_name" gorm:"not null"`
	ContactEmail  string    `json:"contact_email" gorm:"not null"`
	State         string    `json:"state" gorm:"not null"`
	CreatedAt     time.Time `json:"created_at"`
}

func (Owner) TableName() string { return "owner_accounts" }

type ownerBinding struct {
	Issuer          string `gorm:"primaryKey"`
	ConsoleTenantID string `gorm:"primaryKey"`
	Subject         string `gorm:"primaryKey"`
	OwnerAccountID  string `gorm:"not null;uniqueIndex"`
	Owner           Owner  `gorm:"foreignKey:OwnerAccountID;references:ID;constraint:OnDelete:RESTRICT"`
}

func (ownerBinding) TableName() string { return "owner_login_bindings" }

type consoleBootstrap struct {
	ID            string `gorm:"primaryKey"`
	Configuration []byte `gorm:"not null"`
	Digest        string `gorm:"not null"`
}

// Store holds persistent control plane data and its authenticated cipher.
type Store struct {
	db        *gorm.DB
	cipher    cipher.AEAD
	keyID     string
	digestKey []byte
}

// Open validates the service encryption key and connects for the service. A SQLite database
// stays in WAL mode. Open does not change the schema; the schema migrations own it.
func Open(ctx context.Context, databaseURL, encodedKey string) (*Store, error) {
	return connect(ctx, databaseURL, encodedKey, true)
}

// controlModels lists every control-plane table for the schema check. configurationRecord
// declares the references from its child tables as has-many relations, and GORM registers them
// on the child tables only when it parses configurationRecord, so it stays before those children.
// A tenant's active_revision has no database foreign key: GORM cannot express the circular
// reference to tenant_configurations, so activation writes the configuration before it sets the revision.
var controlModels = []interface{}{
	&Owner{}, &ownerBinding{}, &consoleBootstrap{}, &appRecord{}, &tenantRecord{}, &configurationRecord{},
	&secretRecord{}, &originRecord{}, &provisioningCredential{}, &receiptRecord{}, &accountAuditEvent{},
	&originProof{}, &originVerification{}, &activation{}, &provisioningBinding{}, &reauthentication{},
	&keyExport{}, &setupCheck{}, &invitationmodel.Issuer{},
}

// SchemaModels returns the current control-plane models in the TAuth database. The schema check
// compares the database with these models after the schema migrations.
func SchemaModels() []interface{} {
	return append([]interface{}(nil), controlModels...)
}

// OpenExisting validates the service encryption key and connects with the stored SQLite journal
// mode. It does not change the schema.
func OpenExisting(ctx context.Context, databaseURL, encodedKey string) (*Store, error) {
	return connect(ctx, databaseURL, encodedKey, false)
}

func connect(ctx context.Context, databaseURL, encodedKey string, writable bool) (*Store, error) {
	store, err := newStore(encodedKey)
	if err != nil {
		return nil, err
	}
	store.db, err = authkit.OpenControlDatabase(ctx, databaseURL, writable)
	if err != nil {
		return nil, err
	}
	return store, nil
}

// CheckTenants loads the console and every active tenant. A database without a console has no tenants.
func CheckTenants(ctx context.Context, transaction *gorm.DB, encodedKey string) error {
	var consoles int64
	if err := transaction.WithContext(ctx).Model(&consoleBootstrap{}).Count(&consoles).Error; err != nil {
		return fmt.Errorf("management.count_consoles: %w", err)
	}
	if consoles == 0 {
		return nil
	}
	store, err := newStore(encodedKey)
	if err != nil {
		return err
	}
	store.db = transaction
	_, err = store.RuntimeTenants(ctx)
	return err
}

func newStore(encodedKey string) (*Store, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("management.encryption_key: require base64 encoded 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("management.cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("management.cipher: %w", err)
	}
	return &Store{cipher: aead, keyID: fmt.Sprintf("%x", sha256.Sum256(key)), digestKey: key}, nil
}

// Close releases the database connection.
func (store *Store) Close() error {
	db, err := store.db.DB()
	if err != nil {
		return err
	}
	return db.Close()
}

func (store *Store) seal(value []byte, binding string) []byte {
	nonce := make([]byte, store.cipher.NonceSize())
	_, _ = rand.Read(nonce)
	return store.cipher.Seal(nonce, nonce, value, []byte(binding))
}
func (store *Store) unseal(value []byte, binding string) ([]byte, error) {
	size := store.cipher.NonceSize()
	if len(value) < size {
		return nil, errors.New("management.ciphertext_invalid")
	}
	plaintext, err := store.cipher.Open(nil, value[:size], value[size:], []byte(binding))
	if err != nil {
		return nil, fmt.Errorf("management.decrypt: %w", err)
	}
	return plaintext, nil
}

// Bootstrap installs the reserved console configuration exactly once.
func (store *Store) Bootstrap(ctx context.Context, file tenants.FileTenant) error {
	document, err := tenants.ResolveDocument(tenants.FileDocument{Tenants: []tenants.FileTenant{file}})
	if err != nil {
		return err
	}
	file = document.Tenants[0]
	if err := validateReservedConsole(file); err != nil {
		return err
	}
	data, err := json.Marshal(file)
	if err != nil {
		return fmt.Errorf("management.encode_console: %w", err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	return store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Lock the console row before reading it, so a concurrent start reads the committed digest.
		if err := tx.Model(&consoleBootstrap{}).Where(clause.Eq{Column: "id", Value: ConsoleTenantID}).Update("id", ConsoleTenantID).Error; err != nil {
			return fmt.Errorf("management.lock_bootstrap: %w", err)
		}
		var existing consoleBootstrap
		err := tx.Where(clause.Eq{Column: "id", Value: ConsoleTenantID}).Take(&existing).Error
		if err == nil {
			// The stored digest covers the encoding of the release that stored the console. Compare
			// the stored console in the current encoding, so an identical file still matches after
			// an upgrade, and store that encoding.
			stored, err := store.decodeConsole(existing)
			if err != nil {
				return err
			}
			current, err := json.Marshal(stored)
			if err != nil {
				return fmt.Errorf("management.encode_console: %w", err)
			}
			if !bytes.Equal(current, data) {
				return errors.New("management.bootstrap_conflict")
			}
			if existing.Digest == digest {
				return nil
			}
			updated := tx.Model(&consoleBootstrap{}).Where(clause.Eq{Column: "id", Value: ConsoleTenantID}).Where(clause.Eq{Column: "digest", Value: existing.Digest}).Updates(map[string]any{
				"configuration": store.seal(data, ConsoleTenantID),
				"digest":        digest,
			})
			if updated.Error != nil {
				return fmt.Errorf("management.save_console_configuration: %w", updated.Error)
			}
			if updated.RowsAffected != 1 {
				return errors.New("management.bootstrap_conflict")
			}
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("management.read_bootstrap: %w", err)
		}
		if err := tx.Create(&consoleBootstrap{ID: ConsoleTenantID, Configuration: store.seal(data, ConsoleTenantID), Digest: digest}).Error; err != nil {
			return fmt.Errorf("management.create_bootstrap: %w", err)
		}
		return nil
	})
}

// Console loads and decrypts the operator-owned console configuration.
func (store *Store) Console(ctx context.Context) (tenants.FileTenant, error) {
	var record consoleBootstrap
	if err := store.db.WithContext(ctx).Where(clause.Eq{Column: "id", Value: ConsoleTenantID}).Take(&record).Error; err != nil {
		return tenants.FileTenant{}, fmt.Errorf("management.read_console: %w", err)
	}
	return store.decodeConsole(record)
}

func (store *Store) decodeConsole(record consoleBootstrap) (tenants.FileTenant, error) {
	data, err := store.unseal(record.Configuration, ConsoleTenantID)
	if err != nil {
		return tenants.FileTenant{}, err
	}
	var file tenants.FileTenant
	if err := json.Unmarshal(data, &file); err != nil {
		return file, fmt.Errorf("management.decode_console: %w", err)
	}
	return file, nil
}

func newID() string {
	value := make([]byte, 16)
	_, _ = rand.Read(value)
	return base64.RawURLEncoding.EncodeToString(value)
}

// OwnerForSubject reads the stable console binding.
func (store *Store) OwnerForSubject(ctx context.Context, issuer, subject string) (Owner, error) {
	var binding ownerBinding
	err := store.db.WithContext(ctx).Preload("Owner").Where(clause.Eq{Column: "issuer", Value: issuer}, clause.Eq{Column: "console_tenant_id", Value: ConsoleTenantID}, clause.Eq{Column: "subject", Value: subject}).First(&binding).Error
	return binding.Owner, err
}

// Provision binds a verified console subject to one persistent owner account.
func (store *Store) Provision(ctx context.Context, issuer, subject, email, display string) (Owner, bool, error) {
	var owner Owner
	created := false
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Serialize enrollment and retry decisions through the singleton console row.
		if err := tx.Model(&consoleBootstrap{}).Where(clause.Eq{Column: "id", Value: ConsoleTenantID}).Update("id", ConsoleTenantID).Error; err != nil {
			return err
		}
		local := &Store{db: tx, cipher: store.cipher}
		existing, err := local.OwnerForSubject(ctx, issuer, subject)
		if err == nil {
			existing.ContactEmail = email
			existing.DisplayName = display
			if err := tx.Model(&existing).Updates(map[string]any{"contact_email": email, "display_name": display}).Error; err != nil {
				return err
			}
			owner = existing
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		owner = Owner{ID: newID(), DisplayName: display, ContactEmail: email, State: "active", CreatedAt: time.Now().UTC()}
		if err := tx.Create(&owner).Error; err != nil {
			return err
		}
		if err := tx.Create(&ownerBinding{Issuer: issuer, ConsoleTenantID: ConsoleTenantID, Subject: subject, OwnerAccountID: owner.ID}).Error; err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		return Owner{}, false, fmt.Errorf("management.provision_owner: %w", err)
	}
	return owner, created, nil
}
