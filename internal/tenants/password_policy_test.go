package tenants

import (
	"encoding/json"
	"testing"
)

func TestTenantPasswordPolicyJSON(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  PasswordPolicy
		valid bool
	}{
		{"omitted", `{}`, PasswordPolicy{}, true},
		{"blank", `{"policy":{}}`, PasswordPolicy{}, true},
		{"selected", `{"policy":{"minimum_length":15,"require_character_mix":true}}`, PasswordPolicy{MinimumLength: 15, RequireCharacterMix: true}, true},
		{"null_policy", `{"policy":null}`, PasswordPolicy{}, false},
		{"null_minimum", `{"policy":{"minimum_length":null}}`, PasswordPolicy{}, false},
		{"null_mix", `{"policy":{"require_character_mix":null}}`, PasswordPolicy{}, false},
		{"unknown", `{"policy":{"unexpected":true}}`, PasswordPolicy{}, false},
		{"wrong_type", `{"policy":[]}`, PasswordPolicy{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var configuration FilePasswordAuth
			err := json.Unmarshal([]byte(test.input), &configuration)
			if !test.valid {
				if err == nil {
					t.Fatal("invalid policy accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if configuration.Policy != test.want {
				t.Fatalf("policy = %+v, want %+v", configuration.Policy, test.want)
			}
		})
	}
}

func TestTenantPasswordPolicy(t *testing.T) {
	for _, test := range []struct {
		name   string
		policy PasswordPolicy
		valid  bool
	}{
		{"blank", PasswordPolicy{}, true},
		{"minimum", PasswordPolicy{MinimumLength: 15}, true},
		{"mix", PasswordPolicy{RequireCharacterMix: true}, true},
		{"both", PasswordPolicy{MinimumLength: 1024, RequireCharacterMix: true}, true},
		{"negative", PasswordPolicy{MinimumLength: -1}, false},
		{"outside_config_bound", PasswordPolicy{MinimumLength: 1025}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := buildTestTenant("policy", []string{"https://policy.example.com"}, "policy.example.com", "policy_session", "policy_refresh", "policy-key")
			file.PasswordAuth.Policy = test.policy
			config, err := LoadResolvedConfig(FileDocument{Tenants: []FileTenant{file}})
			if !test.valid {
				if err == nil {
					t.Fatal("invalid policy accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if actual := config.Tenants()[0].PasswordPolicy(); actual != test.policy {
				t.Fatalf("policy = %+v, want %+v", actual, test.policy)
			}
		})
	}
}
