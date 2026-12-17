package deploymentconfig

import (
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
)

func TestTenantPasswordPolicyRemainsInternalDuringProvisioning(t *testing.T) {
	for _, test := range []struct {
		name   string
		policy string
	}{
		{"blank", `{}`},
		{"minimum", `{"minimum_length":15}`},
		{"mixed", `{"minimum_length":9,"require_character_mix":true}`},
		{"negative", `{"minimum_length":-1}`},
		{"over_bound", `{"minimum_length":1025}`},
		{"unknown", `{"unexpected":true}`},
		{"null_policy", `null`},
		{"null_minimum", `{"minimum_length":null}`},
		{"null_mix", `{"require_character_mix":null}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := strings.Replace(githubContribution, `"jwt_signing_key":`, `"password_auth":{"enabled":true,"policy":`+test.policy+`},"jwt_signing_key":`, 1)
			if _, err := ResolveContribution([]byte(input)); err == nil {
				t.Fatal("provisioning accepted an owner password policy")
			}
		})
	}
	input := strings.Replace(githubContribution, `"jwt_signing_key":`, `"password_auth":{"enabled":true},"jwt_signing_key":`, 1)
	projection, err := ResolveContribution([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if projection.Tenant.PasswordAuth.Policy != (tenants.PasswordPolicy{}) {
		t.Fatal("provisioning created password requirements")
	}
}
