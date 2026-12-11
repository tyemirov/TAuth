package oauthserver

// SchemaModels returns the current models of the OAuth tables in the TAuth database. The schema
// check compares the database with these models after the schema migrations.
func SchemaModels() []interface{} {
	return []interface{}{
		&databaseAuthorizationRequest{}, &databaseAuthorizationCode{}, &databaseConsent{},
		&databaseOAuthRefreshToken{}, &databaseCapacityLock{},
	}
}
