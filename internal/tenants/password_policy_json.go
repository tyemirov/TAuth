package tenants

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// UnmarshalJSON accepts a typed policy object and rejects explicit null values.
func (policy *PasswordPolicy) UnmarshalJSON(payload []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return fmt.Errorf("%w: tenant.invalid_password_policy: %v", ErrInvalidTenantConfig, err)
	}
	if fields == nil {
		return fmt.Errorf("%w: tenant.invalid_password_policy", ErrInvalidTenantConfig)
	}
	for _, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("%w: tenant.invalid_password_policy", ErrInvalidTenantConfig)
		}
	}
	type policyFields PasswordPolicy
	var decoded policyFields
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return fmt.Errorf("%w: tenant.invalid_password_policy: %v", ErrInvalidTenantConfig, err)
	}
	*policy = PasswordPolicy(decoded)
	return nil
}
