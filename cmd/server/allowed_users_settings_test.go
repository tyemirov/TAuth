package main

import (
	"reflect"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/testsupport"
)

// TestConsoleAllowedUsersHTTP changes the sign-in restriction through the owner configuration.
func TestConsoleAllowedUsersHTTP(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		created, headers := owner.request("POST", controlplane.TenantsPath, owner.tenantInput("Allowed users"), 201, "Idempotency-Key", "allowed-users")
		path := headers.Get("Location") + "/configuration"
		saved, headers := owner.request("GET", path, nil, 200)
		if value, present := saved["allowed_users"]; !present || value != nil {
			t.Fatalf("new tenant allowed users = %v, present = %t", value, present)
		}
		body := passwordPolicyConfigurationInput(saved)
		for _, rejected := range []struct {
			name   string
			value  any
			status int
			code   string
		}{
			{"single value", "owner@example.com", 400, "management.body_invalid"},
			{"invalid email", []string{"owner"}, 422, "management.allowed_users_invalid"},
			{"null entry", []any{nil}, 422, "management.allowed_users_invalid"},
			{"duplicate", []string{"owner@example.com", "Owner@Example.com"}, 422, "management.allowed_users_invalid"},
		} {
			body["allowed_users"] = rejected.value
			failure, _ := owner.request("PUT", path, body, rejected.status, "If-Match", headers.Get("ETag"))
			if failure["code"] != rejected.code {
				t.Fatalf("%s: code = %v, want %s", rejected.name, failure["code"], rejected.code)
			}
		}
		for _, step := range []struct {
			name   string
			change func()
			want   any
			stored []string
		}{
			{"list", func() { body["allowed_users"] = []string{" Owner@Example.com "} }, []any{"owner@example.com"}, []string{"owner@example.com"}},
			{"omitted keeps the list", func() { delete(body, "allowed_users") }, []any{"owner@example.com"}, []string{"owner@example.com"}},
			{"empty", func() { body["allowed_users"] = []string{} }, []any{}, []string{}},
			{"null removes the list", func() { body["allowed_users"] = nil }, nil, nil},
		} {
			step.change()
			saved, headers = owner.request("PUT", path, body, 200, "If-Match", headers.Get("ETag"))
			if !reflect.DeepEqual(saved["allowed_users"], step.want) {
				t.Fatalf("%s: allowed users = %#v, want %#v", step.name, saved["allowed_users"], step.want)
			}
			if active := providerFile(owner, created["id"].(string)).AllowedUsers; !reflect.DeepEqual(active, step.stored) {
				t.Fatalf("%s: active allowed users = %#v, want %#v", step.name, active, step.stored)
			}
		}
	})
}

// TestConsoleAllowedUsersKeepProvisioning verifies that an owner edit restricts sign-in and that the
// next contribution without the field keeps it.
func TestConsoleAllowedUsersKeepProvisioning(t *testing.T) {
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		owner := tenant.owner
		saved, headers := owner.request("GET", tenant.path+"/configuration", nil, 200)
		body := passwordPolicyConfigurationInput(saved)
		body["allowed_users"] = []string{allowedOwnerSubject + "@example.com"}
		owner.request("PUT", tenant.path+"/configuration", body, 200, "If-Match", headers.Get("ETag"))
		check := func(stage string) {
			t.Helper()
			if !tenant.oauthGoogleLogin(allowedOwnerSubject) || tenant.oauthGoogleLogin(otherUserSubject) {
				t.Fatalf("%s: only the listed user must sign in", stage)
			}
		}
		check("owner edit")
		tenant.activate(tenant.save(2, testsupport.LLMProxyMCPResource))
		check("next contribution")
	})
}
