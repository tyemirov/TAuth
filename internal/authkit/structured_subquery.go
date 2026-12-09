package authkit

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// accountKeyColumns names the composite account key used in tuple predicates.
var accountKeyColumns = []clause.Column{{Name: "tenant_id"}, {Name: "account_id"}}

// newSubquery starts a statement that shares the connection of db but none of its conditions.
func newSubquery(db *gorm.DB) *gorm.DB {
	return db.Session(&gorm.Session{NewDB: true})
}

// inSubquery renders a membership predicate over a subquery; column may be a tuple of columns.
func inSubquery(column any, subquery *gorm.DB) clause.Eq {
	return clause.Eq{Column: column, Value: []any{subquery}}
}

// notInSubquery renders a negated membership predicate over a subquery. The subquery must not select NULL values.
func notInSubquery(column any, subquery *gorm.DB) clause.Neq {
	return clause.Neq{Column: column, Value: []any{subquery}}
}

// accountKeyValues renders a literal list of composite account keys for a tuple IN predicate.
func accountKeyValues(keys [][]any) clause.IN {
	values := make([]any, len(keys))
	for index, key := range keys {
		values[index] = key
	}
	return clause.IN{Column: accountKeyColumns, Values: values}
}
