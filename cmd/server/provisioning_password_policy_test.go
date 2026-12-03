package main

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/tyemirov/tauth/internal/tenants"
	"gorm.io/gorm/clause"
)

func TestConsoleProvisioningPreservesOwnerPasswordPolicy(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		credential, _ := owner.request("POST", "/api/management/provisioning-credentials", map[string]any{
			"app_id": owner.fixtureApp(), "name": "Policy Gateway", "operations": []string{"read", "configure", "activate"}, "tenant_ids": []string{}, "allow_create": true,
		}, 201, "Idempotency-Key", "policy-gateway")
		machine := owner
		client := *owner.client
		client.Jar = nil
		machine.client, machine.origin = &client, ""
		auth := []string{"Authorization", "Bearer " + credential["token"].(string)}
		_, created := machine.request("POST", "/api/management/tenants", map[string]any{"id": "policy-gateway-app", "name": "Policy application"}, 201, append(auth, "Idempotency-Key", "policy-gateway-app")...)
		path := created.Get("Location")
		configurationPath := path + "/configuration"
		_, current := machine.request("GET", configurationPath, nil, 200, auth...)
		desired := map[string]any{
			"id": "policy-gateway-app", "display_name": "Policy application", "origins": []string{"http://localhost:9381"},
			"google_web_client_id": map[string]any{"resource": "private", "output": "client"},
			"jwt_signing_key":      map[string]any{"resource": "private", "output": "key"},
			"cookie":               map[string]any{"domain": "", "session_name": "policy_gateway_session", "refresh_name": "policy_gateway_refresh"},
			"password_auth":        map[string]any{"enabled": true},
		}
		contribution := map[string]any{
			"owner": "policy-application", "id": "authentication", "kind": "tauth_tenant",
			"desired": map[string]any{"kind": "tauth_tenant", "id": "authentication", "capability": "tauth.tenants", "version": 1, "tenant": desired},
			"outputs": map[string]any{"google-web-client-id": map[string]any{"value": "policy-gateway-client"}, "jwt-signing-key": map[string]any{"value": "policy-gateway-signing-key"}},
		}
		provisioning := map[string]any{"generation": 1, "contribution": contribution}
		payload := map[string]any{"provisioning": provisioning}

		passwordAuth := desired["password_auth"].(map[string]any)
		passwordAuth["policy"] = map[string]any{}
		machine.request("PUT", configurationPath, payload, 422, append(auth, "If-Match", current.Get("ETag"))...)
		delete(passwordAuth, "policy")
		saved, current := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", current.Get("ETag"))...)
		machine.request("POST", path+"/activations", map[string]any{"revision": saved["revision"]}, 201, append(auth, "If-Match", current.Get("ETag"), "Idempotency-Key", "initial-policy-activation")...)

		for index, policy := range []map[string]any{
			{"minimum_length": float64(8), "require_character_mix": true},
			{},
		} {
			configuration, headers := owner.request("GET", configurationPath, nil, 200)
			ownerInput := passwordPolicyConfigurationInput(configuration)
			ownerInput["password_policy"] = policy
			changed, changedHeaders := owner.request("PUT", configurationPath, ownerInput, 200, "If-Match", headers.Get("ETag"))
			active, _ := owner.request("GET", path, nil, 200)
			if active["active_revision"] != changed["revision"] {
				t.Fatal("owner policy edit was not activated")
			}
			replayed, replayedHeaders := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", changedHeaders.Get("ETag"))...)
			if replayed["revision"] != changed["revision"] || replayedHeaders.Get("ETag") != changedHeaders.Get("ETag") {
				t.Fatal("same-generation replay overwrote the owner revision")
			}
			if !reflect.DeepEqual(replayed["password_policy"], changed["password_policy"]) {
				t.Fatal("same-generation replay lost the owner policy")
			}

			provisioning["generation"] = index + 2
			desired["display_name"] = fmt.Sprintf("Policy deployment %d", index+2)
			next, nextHeaders := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", replayedHeaders.Get("ETag"))...)
			if !reflect.DeepEqual(next["password_policy"], changed["password_policy"]) {
				t.Fatal("new provisioning generation changed the owner policy")
			}
			pendingInput := passwordPolicyConfigurationInput(next)
			pendingInput["password_policy"] = map[string]any{"minimum_length": 19}
			rejected, _ := owner.request("PUT", configurationPath, pendingInput, 409, "If-Match", nextHeaders.Get("ETag"))
			if rejected["code"] != "management.configuration_provisioning_pending" {
				t.Fatalf("unexpected pending draft rejection: %v", rejected)
			}
			stillActive, _ := owner.request("GET", path, nil, 200)
			if stillActive["active_revision"] != changed["revision"] {
				t.Fatal("policy edit activated an unrelated pending Gateway draft")
			}
			machine.request("POST", path+"/activations", map[string]any{"revision": next["revision"]}, 201, append(auth, "If-Match", nextHeaders.Get("ETag"), "Idempotency-Key", fmt.Sprintf("policy-activation-%d", index+2))...)
			wantPolicy := tenants.PasswordPolicy{MinimumLength: 8, RequireCharacterMix: true}
			if index == 1 {
				wantPolicy = tenants.PasswordPolicy{}
			}
			if actual := providerFile(owner, "policy-gateway-app").PasswordAuth.Policy; actual != wantPolicy {
				t.Fatalf("active policy = %+v, want %+v", actual, wantPolicy)
			}
			var record struct{ OperatorIntegration bool }
			if err := providerFixtureDB(owner).Table("tenant_configurations").Where(clause.Eq{Column: "tenant_id", Value: "policy-gateway-app"}).Where(clause.Eq{Column: "revision", Value: changed["revision"]}).Take(&record).Error; err != nil || !record.OperatorIntegration {
				t.Fatalf("owner policy edit lost operator integration metadata: %v", err)
			}
		}

		active, tenantHeaders := owner.request("GET", path, nil, 200)
		activeRevision := active["active_revision"]
		owner.request("PATCH", path, map[string]any{"state": "suspended"}, 200, "If-Match", tenantHeaders.Get("ETag"))
		for _, policy := range []map[string]any{{"minimum_length": 10}, {"minimum_length": 12, "require_character_mix": true}, {}} {
			configuration, headers := owner.request("GET", configurationPath, nil, 200)
			input := passwordPolicyConfigurationInput(configuration)
			input["password_policy"] = policy
			changed, changedHeaders := owner.request("PUT", configurationPath, input, 200, "If-Match", headers.Get("ETag"))
			suspended, _ := owner.request("GET", path, nil, 200)
			if suspended["state"] != "suspended" || suspended["active_revision"] != activeRevision {
				t.Fatal("owner password policy edit resumed authentication")
			}
			replayed, _ := machine.request("PUT", configurationPath, payload, 200, append(auth, "If-Match", changedHeaders.Get("ETag"))...)
			if replayed["revision"] != changed["revision"] || !reflect.DeepEqual(replayed["password_policy"], changed["password_policy"]) {
				t.Fatal("suspended owner policy edit invalidated the provisioning binding")
			}
		}
		latest, latestHeaders := owner.request("GET", configurationPath, nil, 200)
		blank := latest["password_policy"].(map[string]any)
		if blank["minimum_length"] != float64(0) || blank["require_character_mix"] != false {
			t.Fatal("repeated suspended edits did not clear the password policy")
		}
		owner.request("POST", path+"/activations", map[string]any{"revision": latest["revision"]}, 201, "If-Match", latestHeaders.Get("ETag"), "Idempotency-Key", "owner-resume-policy")

		configuration, headers := owner.request("GET", configurationPath, nil, 200)
		unrelated := passwordPolicyConfigurationInput(configuration)
		unrelated["session_ttl"] = "16m"
		unrelatedSaved, edited := owner.request("PUT", configurationPath, unrelated, 200, "If-Match", headers.Get("ETag"))
		var unrelatedRecord struct{ OperatorIntegration bool }
		if err := providerFixtureDB(owner).Table("tenant_configurations").Where(clause.Eq{Column: "tenant_id", Value: "policy-gateway-app"}).Where(clause.Eq{Column: "revision", Value: unrelatedSaved["revision"]}).Take(&unrelatedRecord).Error; err != nil || unrelatedRecord.OperatorIntegration {
			t.Fatalf("ordinary owner edit retained operator integration metadata: %v", err)
		}
		provisioning["generation"] = 4
		machine.request("PUT", configurationPath, payload, 412, append(auth, "If-Match", edited.Get("ETag"))...)
		unrelated["password_policy"] = map[string]any{"minimum_length": 11}
		_, edited = owner.request("PUT", configurationPath, unrelated, 200, "If-Match", edited.Get("ETag"))
		machine.request("PUT", configurationPath, payload, 412, append(auth, "If-Match", edited.Get("ETag"))...)
	})
}

func passwordPolicyConfigurationInput(configuration map[string]any) map[string]any {
	input := map[string]any{}
	for _, key := range []string{"google_web_client_id", "frontend_origins", "api_base_url", "local_development", "session_ttl", "refresh_ttl"} {
		input[key] = configuration[key]
	}
	return input
}
