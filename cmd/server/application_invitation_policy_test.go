package main

import (
	"net/http/cookiejar"
	"regexp"
	"strings"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
	"gorm.io/gorm/clause"
)

func TestApplicationInvitationOwnerPolicyHTTP(t *testing.T) {
	withManagementService(t, consoleGoogleValidator{}, func(owner consoleHTTP) {
		input := owner.tenantInput("Application invitation policy")
		tenant, headers := owner.request("POST", controlplane.TenantsPath, input, 201, "Idempotency-Key", "policy-tenant")
		tenantPath := headers.Get("Location")
		path := tenantPath + "/application-invitations"
		_, configuration := owner.request("GET", tenantPath+"/configuration", nil, 200)
		initial, read := owner.request("GET", path, nil, 200)
		initialTag := read.Get("ETag")
		if initial["enabled"] != false || initial["credential_configured"] != false || initial["version"] != float64(1) || len(initial) != 3 || initialTag == "" || !strings.Contains(read.Get("Cache-Control"), "no-store") {
			t.Fatal("a new tenant must have a private, disabled, uncredentialed policy")
		}
		enable := map[string]string{"action": "enable"}
		rotate := map[string]string{"action": "rotate"}
		conditional := []string{"If-Match", initialTag, "Idempotency-Key", "enable-policy"}
		owner.request("POST", path, enable, 403, append(conditional, "X-TAuth-CSRF", "")...)
		owner.request("POST", path, enable, 400, "If-Match", initialTag)
		owner.request("POST", path, enable, 428, "Idempotency-Key", "missing-match")
		owner.request("POST", path, map[string]string{"action": "enable", "app_id": "other"}, 400, conditional...)
		owner.request("POST", path, map[string]string{"action": "invalid"}, 422, conditional...)
		machine, auth, _ := providerCredential(owner, input["app_id"].(string), tenant["id"].(string), []string{"read", "configure", "activate"}, "policy-machine")
		machine.request("GET", path, nil, 403, auth...)
		machine.request("POST", path, enable, 403, append(auth, conditional...)...)
		other := owner
		copied := *owner.client
		copied.Jar, _ = cookiejar.New(nil)
		other.client = &copied
		other.login("other-policy-owner", "console-client")
		other.request("PUT", controlplane.OwnerPath, nil, 201)
		other.request("GET", path, nil, 404)
		other.request("POST", path, enable, 404, conditional...)

		active, enabled := owner.request("POST", path, enable, 200, conditional...)
		if active["enabled"] != true || active["credential_configured"] != false || len(active) != 3 || enabled.Get("ETag") == initialTag {
			t.Fatal("enabling must leave the credential empty until explicitly issued")
		}
		owner.request("POST", path, rotate, 409, conditional...)
		owner.request("POST", path, rotate, 412, "If-Match", initialTag, "Idempotency-Key", "stale")
		issue := []string{"If-Match", enabled.Get("ETag"), "Idempotency-Key", "first-credential"}
		issued, issuedHeader := owner.request("POST", path, rotate, 200, issue...)
		token, ok := issued["credential"].(string)
		if !ok || !regexp.MustCompile("^tauthi_[0-9a-f]{64}$").MatchString(token) || issued["credential_configured"] != true || issued["enabled"] != true || len(issued) != 4 || !strings.Contains(issuedHeader.Get("Cache-Control"), "no-store") {
			t.Fatal("first issue failed to return one scoped credential")
		}
		replay, replayHeader := owner.request("POST", path, rotate, 200, issue...)
		current, currentHeader := owner.request("GET", path, nil, 200)
		for _, result := range []map[string]any{replay, current} {
			if len(result) != 3 || result["credential_configured"] != true || result["enabled"] != true || result["version"] != issued["version"] {
				t.Fatal("a receipt or subsequent read exposed a credential or changed the policy")
			}
		}
		if replayHeader.Get("ETag") != issuedHeader.Get("ETag") || currentHeader.Get("ETag") != issuedHeader.Get("ETag") {
			t.Fatal("replay must retain the issued version")
		}
		rotated, next := owner.request("POST", path, rotate, 200, "If-Match", currentHeader.Get("ETag"), "Idempotency-Key", "replace")
		if replacement, ok := rotated["credential"].(string); !ok || replacement == token || replacement == "" {
			t.Fatal("rotation must replace the credential")
		}
		disabled, off := owner.request("POST", path, map[string]string{"action": "disable"}, 200, "If-Match", next.Get("ETag"), "Idempotency-Key", "off")
		if disabled["enabled"] != false || disabled["credential_configured"] != true || len(disabled) != 3 {
			t.Fatal("disabling must retain the credential for status reads")
		}
		revoked, _ := owner.request("POST", path, map[string]string{"action": "revoke"}, 200, "If-Match", off.Get("ETag"), "Idempotency-Key", "revoke")
		if revoked["enabled"] != false || revoked["credential_configured"] != false || len(revoked) != 3 {
			t.Fatal("revocation must remove only the credential")
		}
		_, after := owner.request("GET", tenantPath+"/configuration", nil, 200)
		if after.Get("ETag") != configuration.Get("ETag") {
			t.Fatal("the application invitation permission changed a configuration revision")
		}
		events, _ := owner.request("GET", tenantPath+"/audit-events", nil, 200)
		actions := map[string]int{}
		for _, item := range events["items"].([]any) {
			event := item.(map[string]any)
			if action := event["operation"].(string); strings.HasPrefix(action, "application_invitations.") {
				actions[action]++
			}
		}
		if actions["application_invitations.enable"] != 1 || actions["application_invitations.disable"] != 1 || actions["application_invitations.rotate"] != 2 || actions["application_invitations.revoke"] != 1 {
			t.Fatal("policy audit must record each successful mutation exactly once")
		}
		// A still-valid console session cannot keep an inactive owner's grant alive.
		account, _ := owner.request("GET", controlplane.OwnerPath, nil, 200)
		db := providerFixtureDB(owner)
		if err := db.Model(&controlplane.Owner{}).Where(clause.Eq{Column: "id", Value: account["id"]}).Update("state", "inactive").Error; err != nil {
			t.Fatal(err)
		}
		owner.request("GET", path, nil, 403)
		owner.request("POST", path, enable, 403, conditional...)
	})
}
