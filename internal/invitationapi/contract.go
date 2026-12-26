// Package invitationapi defines the HTTP contract shared by the invitation
// service and its Go client.
package invitationapi

import "regexp"

// BasePath is the service-only route prefix.
const BasePath = "/api/management/application-invitations"

// CollectionPath addresses the invitations for one validated App and tenant.
func CollectionPath(appID, tenantID string) string {
	return BasePath + "/apps/" + appID + "/tenants/" + tenantID + "/invitations"
}

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidKey reports whether key can identify a registration or delivery attempt.
func ValidKey(key string) bool {
	return keyPattern.MatchString(key)
}
