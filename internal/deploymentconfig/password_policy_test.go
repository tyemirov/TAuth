package deploymentconfig

import (
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
)

func TestTenantPasswordPolicyRendering(t *testing.T) {
	for _, test := range []struct {
		name   string
		policy string
		want   tenants.PasswordPolicy
		valid  bool
	}{
		{"blank", `{}`, tenants.PasswordPolicy{}, true},
		{"minimum", `{"minimum_length":15}`, tenants.PasswordPolicy{MinimumLength: 15}, true},
		{"mixed", `{"minimum_length":9,"require_character_mix":true}`, tenants.PasswordPolicy{MinimumLength: 9, RequireCharacterMix: true}, true},
		{"negative", `{"minimum_length":-1}`, tenants.PasswordPolicy{}, false},
		{"over_bound", `{"minimum_length":1025}`, tenants.PasswordPolicy{}, false},
		{"unknown", `{"unexpected":true}`, tenants.PasswordPolicy{}, false},
		{"null_policy", `null`, tenants.PasswordPolicy{}, false},
		{"null_minimum", `{"minimum_length":null}`, tenants.PasswordPolicy{}, false},
		{"null_mix", `{"require_character_mix":null}`, tenants.PasswordPolicy{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := strings.Replace(githubDeploymentInput, `"jwt_signing_key":`, `"password_auth":{"enabled":true,"policy":`+test.policy+`},"jwt_signing_key":`, 1)
			projection, err := resolveGitHubFixture(input)
			if !test.valid {
				if err == nil {
					t.Fatal("invalid policy rendered")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if actual := projection.Tenant.PasswordAuth.Policy; actual != test.want {
				t.Fatalf("rendered policy = %+v, want %+v", actual, test.want)
			}
		})
	}
}
