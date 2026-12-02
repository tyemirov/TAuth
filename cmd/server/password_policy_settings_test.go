package main

import (
	"reflect"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
)

func TestConsolePasswordPolicySettings(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		_, created := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Password policy"), 201, "Idempotency-Key", "password-policy")
		path := created.Get("Location")
		config, headers := owner.request("GET", path+"/configuration", nil, 200)
		empty := map[string]any{"minimum_length": float64(0), "require_character_mix": false}
		if !reflect.DeepEqual(config["password_policy"], empty) {
			t.Fatalf("new tenant policy = %v, want %v", config["password_policy"], empty)
		}
		body := map[string]any{}
		for _, key := range []string{"google_web_client_id", "frontend_origins", "api_base_url", "local_development", "session_ttl", "refresh_ttl"} {
			body[key] = config[key]
		}
		policy := map[string]any{"minimum_length": float64(15), "require_character_mix": true}
		body["password_policy"] = policy
		saved, headers := owner.request("PUT", path+"/configuration", body, 200, "If-Match", headers.Get("ETag"))
		if !reflect.DeepEqual(saved["password_policy"], policy) {
			t.Fatalf("saved policy = %v", saved["password_policy"])
		}
		current, _ := owner.request("GET", path, nil, 200)
		if current["active_revision"] != saved["revision"] {
			t.Fatal("password policy edit was not activated")
		}
		if actual := providerFile(owner, current["id"].(string)).PasswordAuth.Policy; actual.MinimumLength != 15 || !actual.RequireCharacterMix {
			t.Fatalf("active policy = %+v", actual)
		}
		delete(body, "password_policy")
		body["session_ttl"] = "16m"
		saved, headers = owner.request("PUT", path+"/configuration", body, 200, "If-Match", headers.Get("ETag"))
		if !reflect.DeepEqual(saved["password_policy"], policy) {
			t.Fatal("unrelated edit cleared password policy")
		}
		for _, invalid := range []any{nil, map[string]any{"minimum_length": -1}, map[string]any{"minimum_length": 1025}, map[string]any{"minimum_length": 1.5}, map[string]any{"unknown": true}, map[string]any{"minimum_length": nil}, map[string]any{"require_character_mix": nil}} {
			body["password_policy"] = invalid
			status := 400
			if policy, ok := invalid.(map[string]any); ok && (policy["minimum_length"] == -1 || policy["minimum_length"] == 1025) {
				status = 422
			}
			owner.request("PUT", path+"/configuration", body, status, "If-Match", headers.Get("ETag"))
		}
		body["password_policy"] = map[string]any{}
		saved, _ = owner.request("PUT", path+"/configuration", body, 200, "If-Match", headers.Get("ETag"))
		if !reflect.DeepEqual(saved["password_policy"], empty) {
			t.Fatal("empty policy did not remove tenant requirements")
		}
	})
}
