package databaseschema

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	storedConfigurationPurpose = "configuration"
	storedInsecureHTTPField    = "allow_insecure_http"
	storedOriginsField         = "tenant_origins"
	httpPrefix                 = "http://"
	httpsPrefix                = "https://"
)

// storedConfigurationCipher is a frozen copy of the v2.2 encryption of stored tenant configurations.
type storedConfigurationCipher struct {
	aead  cipher.AEAD
	keyID string
}

func newStoredConfigurationCipher(encodedKey string) (storedConfigurationCipher, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil {
		return storedConfigurationCipher{}, fmt.Errorf("decode the tenant encryption key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return storedConfigurationCipher{}, fmt.Errorf("read the tenant encryption key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return storedConfigurationCipher{}, err
	}
	return storedConfigurationCipher{aead: aead, keyID: fmt.Sprintf("%x", sha256.Sum256(key))}, nil
}

func (sealer storedConfigurationCipher) seal(value []byte, binding string) []byte {
	nonce := make([]byte, sealer.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return sealer.aead.Seal(nonce, nonce, value, []byte(binding))
}

func (sealer storedConfigurationCipher) open(value []byte, binding string) ([]byte, error) {
	size := sealer.aead.NonceSize()
	if len(value) < size {
		return nil, errors.New("the ciphertext is invalid")
	}
	return sealer.aead.Open(nil, value[:size], value[size:], []byte(binding))
}

// requireHTTPS removes the insecure HTTP setting from the stored tenant configurations. The URLs of
// a tenant that used the setting change from HTTP to HTTPS. Other tenants keep their URLs.
func requireHTTPS(encodedKey string) func(*gorm.DB) error {
	return func(transaction *gorm.DB) error {
		var consoles []baselineConsoleBootstrap
		if err := transaction.Find(&consoles).Error; err != nil {
			return err
		}
		var configurations []baselineConfigurationRecord
		if err := transaction.Find(&configurations).Error; err != nil {
			return err
		}
		if len(consoles) == 0 && len(configurations) == 0 {
			return nil
		}
		sealer, err := newStoredConfigurationCipher(encodedKey)
		if err != nil {
			return err
		}
		for _, console := range consoles {
			if err := secureStoredConsole(transaction, sealer, console); err != nil {
				return fmt.Errorf("tenant=%s: %w", console.ID, err)
			}
		}
		for _, configuration := range configurations {
			if err := secureStoredConfiguration(transaction, sealer, configuration); err != nil {
				return fmt.Errorf("tenant=%s revision=%d: %w", configuration.TenantID, configuration.Revision, err)
			}
		}
		return nil
	}
}

func secureStoredConsole(transaction *gorm.DB, sealer storedConfigurationCipher, console baselineConsoleBootstrap) error {
	document, err := sealer.open(console.Configuration, console.ID)
	if err != nil {
		return fmt.Errorf("decrypt the configuration: %w", err)
	}
	secured, _, err := secureTenantDocument(document)
	if err != nil {
		return err
	}
	return transaction.Model(&baselineConsoleBootstrap{}).Where(clause.Eq{Column: "id", Value: console.ID}).Updates(map[string]any{
		"configuration": sealer.seal(secured, console.ID),
		"digest":        fmt.Sprintf("%x", sha256.Sum256(secured)),
	}).Error
}

func secureStoredConfiguration(transaction *gorm.DB, sealer storedConfigurationCipher, configuration baselineConfigurationRecord) error {
	var reference struct {
		SecretID string `json:"secret_id"`
	}
	if err := json.Unmarshal([]byte(configuration.Configuration), &reference); err != nil {
		return fmt.Errorf("decode the configuration reference: %w", err)
	}
	selected := []clause.Expression{
		clause.Eq{Column: "tenant_id", Value: configuration.TenantID},
		clause.Eq{Column: "id", Value: reference.SecretID},
		clause.Eq{Column: "purpose", Value: storedConfigurationPurpose},
	}
	var secret baselineSecretRecord
	if err := transaction.Clauses(clause.Where{Exprs: selected}).Take(&secret).Error; err != nil {
		return fmt.Errorf("read the configuration: %w", err)
	}
	binding, err := json.Marshal([]string{secret.TenantID, secret.ID, secret.Purpose, sealer.keyID})
	if err != nil {
		return err
	}
	document, err := sealer.open(secret.EncryptedValue, string(binding))
	if err != nil {
		return fmt.Errorf("decrypt the configuration: %w", err)
	}
	secured, insecure, err := secureTenantDocument(document)
	if err != nil {
		return err
	}
	if err := transaction.Model(&baselineSecretRecord{}).Clauses(clause.Where{Exprs: selected}).
		Update("encrypted_value", sealer.seal(secured, string(binding))).Error; err != nil {
		return err
	}
	if !insecure {
		return nil
	}
	revision := clause.Where{Exprs: []clause.Expression{
		clause.Eq{Column: "tenant_id", Value: configuration.TenantID},
		clause.Eq{Column: "revision", Value: configuration.Revision},
	}}
	if err := transaction.Model(&baselineConfigurationRecord{}).Clauses(revision).
		Update("api_base_url", secureURL(configuration.APIBaseURL)).Error; err != nil {
		return err
	}
	var origins []baselineOriginRecord
	if err := transaction.Clauses(revision).Find(&origins).Error; err != nil {
		return err
	}
	for _, origin := range origins {
		if secureURL(origin.Origin) == origin.Origin {
			continue
		}
		if err := transaction.Clauses(revision).Where(clause.Eq{Column: "origin", Value: origin.Origin}).Delete(&baselineOriginRecord{}).Error; err != nil {
			return err
		}
		origin.Origin = secureURL(origin.Origin)
		if err := transaction.Clauses(clause.OnConflict{DoNothing: true}).Create(&origin).Error; err != nil {
			return err
		}
	}
	return nil
}

// secureTenantDocument removes the insecure HTTP setting and reports whether the tenant used it.
func secureTenantDocument(encoded []byte) ([]byte, bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return nil, false, fmt.Errorf("decode the configuration: %w", err)
	}
	insecure := document[storedInsecureHTTPField] == true
	delete(document, storedInsecureHTTPField)
	if insecure {
		secureOrigins(document)
		account := objectAt(document, "account_management")
		secureFields(objectAt(account, "email_delivery"), "email_verification_url", "password_reset_url", "password_link_url", "password_invitation_url")
		secureFields(objectAt(document, "apple_oauth"), "redirect_uri", "authorization_endpoint", "token_endpoint", "jwks_url")
		oauth := objectAt(document, "oauth")
		for _, resource := range objectsAt(oauth, "resources") {
			secureFields(resource, "identifier")
		}
		for _, client := range objectsAt(oauth, "clients") {
			for _, grant := range objectsAt(client, "grants") {
				secureFields(grant, "resource")
			}
		}
	}
	secured, err := json.Marshal(document)
	return secured, insecure, err
}

func secureOrigins(document map[string]any) {
	origins, _ := document[storedOriginsField].([]any)
	seen := map[string]bool{}
	secured := []any{}
	for _, value := range origins {
		origin, _ := value.(string)
		origin = secureURL(origin)
		if !seen[origin] {
			seen[origin] = true
			secured = append(secured, origin)
		}
	}
	document[storedOriginsField] = secured
}

func secureFields(object map[string]any, names ...string) {
	for _, name := range names {
		if address, ok := object[name].(string); ok {
			object[name] = secureURL(address)
		}
	}
}

func secureURL(address string) string {
	if len(address) >= len(httpPrefix) && strings.EqualFold(address[:len(httpPrefix)], httpPrefix) {
		return httpsPrefix + address[len(httpPrefix):]
	}
	return address
}

func objectAt(object map[string]any, name string) map[string]any {
	child, _ := object[name].(map[string]any)
	return child
}

func objectsAt(object map[string]any, name string) []map[string]any {
	values, _ := object[name].([]any)
	objects := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if child, ok := value.(map[string]any); ok {
			objects = append(objects, child)
		}
	}
	return objects
}
