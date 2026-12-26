package authkit

// SchemaModels returns the current models of the authkit tables in the TAuth database. The schema
// check compares the database with these models after the schema migrations.
func SchemaModels() []interface{} {
	return []interface{}{
		&refreshTokenRecord{},
		&userProfileRecord{}, &passwordCredentialRecord{}, &databaseAccountRecord{},
		&databaseAccountIdentityRecord{}, &databaseAccountChallengeRecord{}, &databaseAccountErasure{},
		&databaseAppleGrant{}, &databaseErasureProvider{}, &databaseAppleEventReceipt{},
		&databaseAppleErasureSubject{}, &githubTransaction{}, &databaseGitHubCredential{},
		&abuseBudgetRecord{}, &abuseBudgetLock{}, &passwordFailureRecord{}, &passwordInvitationRecord{},
		&applicationInvitationAttempt{},
		&nonceRecord{}, &transientCapacityLock{},
	}
}
