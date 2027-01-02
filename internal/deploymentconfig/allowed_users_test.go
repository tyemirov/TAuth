package deploymentconfig

import (
	"slices"
	"testing"
)

func TestContributionAllowedUsers(t *testing.T) {
	for _, test := range []struct {
		name     string
		change   func(fixtureObject)
		declared bool
		absent   bool
		expected []string
	}{
		{"absent", func(fixtureObject) {}, false, true, nil},
		{"null", func(tenant fixtureObject) { tenant["allowed_users"] = nil }, true, true, nil},
		{"empty", func(tenant fixtureObject) { tenant["allowed_users"] = []string{} }, true, false, []string{}},
		{"listed", func(tenant fixtureObject) { tenant["allowed_users"] = []string{"owner@example.com"} }, true, false, []string{"owner@example.com"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			contribution := browserContribution(t, resourceKindTenant)
			test.change(fixtureTenant(contribution))
			projection, err := resolveFixture(t, contribution)
			if err != nil {
				t.Fatal(err)
			}
			if projection.AllowedUsersDeclared != test.declared {
				t.Fatalf("declared = %t, want %t", projection.AllowedUsersDeclared, test.declared)
			}
			actual := projection.Tenant.AllowedUsers
			if (actual == nil) != test.absent || !slices.Equal(actual, test.expected) {
				t.Fatalf("allowed users = %#v, want %#v", actual, test.expected)
			}
		})
	}
}

func TestContributionRejectsInvalidAllowedUsers(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
	}{
		{"invalid email", []string{"not-an-email"}},
		{"blank email", []string{""}},
		{"duplicate email", []string{"owner@example.com", "Owner@Example.com"}},
		{"single value", "owner@example.com"},
		{"null entry", []any{nil}},
	} {
		t.Run(test.name, func(t *testing.T) {
			contribution := browserContribution(t, resourceKindTenant)
			fixtureTenant(contribution)["allowed_users"] = test.value
			if _, err := resolveFixture(t, contribution); err == nil {
				t.Fatal("invalid allowed users were accepted")
			}
		})
	}
}
