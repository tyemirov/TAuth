package authkit

import (
	"context"
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func structuredSubqueryDialects(t *testing.T) map[string]*gorm.DB {
	t.Helper()
	sqliteDB, err := OpenControlDatabase(context.Background(), sqliteDatabaseURL(t), false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sqliteDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	postgresDB, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 port=1 user=x dbname=x sslmode=disable"}), &gorm.Config{DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*gorm.DB{"sqlite": sqliteDB.Session(&gorm.Session{DryRun: true}), "postgres": postgresDB}
}

func TestStructuredSubqueryRendering(t *testing.T) {
	type rendering struct {
		name     string
		build    func(db *gorm.DB) *gorm.DB
		sqlite   string
		postgres string
		vars     []any
	}
	cases := []rendering{
		{
			name: "refresh family lock",
			build: func(db *gorm.DB) *gorm.DB {
				return lockRefreshFamily(db, "tenant", "token")
			},
			sqlite:   "UPDATE `refresh_tokens` SET `issued_at_unix`=`issued_at_unix` WHERE `tenant_id` = ? AND `token_id` IN (SELECT `root_token_id` FROM `refresh_tokens` WHERE `tenant_id` = ? AND `token_id` = ?)",
			postgres: `UPDATE "refresh_tokens" SET "issued_at_unix"="issued_at_unix" WHERE "tenant_id" = $1 AND "token_id" IN (SELECT "root_token_id" FROM "refresh_tokens" WHERE "tenant_id" = $2 AND "token_id" = $3)`,
			vars:     []any{"tenant", "tenant", "token"},
		},
		{
			name: "refresh family revoke",
			build: func(db *gorm.DB) *gorm.DB {
				return revokeRefreshFamily(db, "tenant", "token", 7)
			},
			sqlite:   "UPDATE `refresh_tokens` SET `revoked_at_unix`=? WHERE `tenant_id` = ? AND `root_token_id` IN (SELECT `root_token_id` FROM `refresh_tokens` WHERE `tenant_id` = ? AND `token_id` = ?)",
			postgres: `UPDATE "refresh_tokens" SET "revoked_at_unix"=$1 WHERE "tenant_id" = $2 AND "root_token_id" IN (SELECT "root_token_id" FROM "refresh_tokens" WHERE "tenant_id" = $3 AND "token_id" = $4)`,
			vars:     []any{int64(7), "tenant", "tenant", "token"},
		},
		{
			name: "refresh family cleanup",
			build: func(db *gorm.DB) *gorm.DB {
				return deleteExpiredRefreshFamilies(db, 9)
			},
			sqlite:   "DELETE FROM `refresh_tokens` WHERE `expires_unix` <= ? AND `root_token_id` IN (SELECT `token_id` FROM `refresh_tokens` WHERE `previous_token_id` = ? AND `expires_unix` <= ?) AND `root_token_id` NOT IN (SELECT `root_token_id` FROM `refresh_tokens` WHERE `expires_unix` > ? AND `root_token_id` IN (SELECT `token_id` FROM `refresh_tokens` WHERE `previous_token_id` = ? AND `expires_unix` <= ?))",
			postgres: `DELETE FROM "refresh_tokens" WHERE "expires_unix" <= $1 AND "root_token_id" IN (SELECT "token_id" FROM "refresh_tokens" WHERE "previous_token_id" = $2 AND "expires_unix" <= $3) AND "root_token_id" NOT IN (SELECT "root_token_id" FROM "refresh_tokens" WHERE "expires_unix" > $4 AND "root_token_id" IN (SELECT "token_id" FROM "refresh_tokens" WHERE "previous_token_id" = $5 AND "expires_unix" <= $6))`,
			vars:     []any{int64(9), "", int64(9), int64(9), "", int64(9)},
		},
		{
			name: "column IN subquery",
			build: func(db *gorm.DB) *gorm.DB {
				open := newSubquery(db).Model(&databaseAccountErasure{}).Select("operation_id").Where(clause.Neq{Column: "state", Value: erasureCompleted})
				var count int64
				return db.Model(&databaseAppleErasureSubject{}).Where(clause.Eq{Column: "tenant_id", Value: "tenant"}, inSubquery("operation_id", open)).Count(&count)
			},
			sqlite:   "SELECT count(*) FROM `apple_erasure_subjects` WHERE `tenant_id` = ? AND `operation_id` IN (SELECT `operation_id` FROM `account_erasures` WHERE `state` <> ?)",
			postgres: `SELECT count(*) FROM "apple_erasure_subjects" WHERE "tenant_id" = $1 AND "operation_id" IN (SELECT "operation_id" FROM "account_erasures" WHERE "state" <> $2)`,
			vars:     []any{"tenant", erasureCompleted},
		},
		{
			name: "column NOT IN subquery",
			build: func(db *gorm.DB) *gorm.DB {
				pending := newSubquery(db).Model(&databaseErasureProvider{}).Select("operation_id").Where(clause.Eq{Column: "operation_id", Value: "op"}, clause.Neq{Column: "state", Value: providerRevoked})
				return db.Model(&databaseAccountErasure{}).Where(clause.Eq{Column: "operation_id", Value: "op"}, notInSubquery("operation_id", pending)).Update("phase", "")
			},
			sqlite:   "UPDATE `account_erasures` SET `phase`=? WHERE `operation_id` = ? AND `operation_id` NOT IN (SELECT `operation_id` FROM `account_erasure_providers` WHERE `operation_id` = ? AND `state` <> ?)",
			postgres: `UPDATE "account_erasures" SET "phase"=$1 WHERE "operation_id" = $2 AND "operation_id" NOT IN (SELECT "operation_id" FROM "account_erasure_providers" WHERE "operation_id" = $3 AND "state" <> $4)`,
			vars:     []any{"", "op", "op", providerRevoked},
		},
		{
			name: "OR with IN subquery",
			build: func(db *gorm.DB) *gorm.DB {
				emails := newSubquery(db).Model(&databaseAccountIdentityRecord{}).Select("provider_id").Where(clause.Eq{Column: "provider", Value: accountProviderPassword})
				var count int64
				return db.Model(&passwordCredentialRecord{}).Where(clause.Eq{Column: "managed_by_config", Value: true}, clause.Or(clause.Eq{Column: "account_id", Value: "acct"}, inSubquery("user_email", emails))).Count(&count)
			},
			sqlite:   "SELECT count(*) FROM `password_credentials` WHERE `managed_by_config` = ? AND (`account_id` = ? OR `user_email` IN (SELECT `provider_id` FROM `account_identities` WHERE `provider` = ?))",
			postgres: `SELECT count(*) FROM "password_credentials" WHERE "managed_by_config" = $1 AND ("account_id" = $2 OR "user_email" IN (SELECT "provider_id" FROM "account_identities" WHERE "provider" = $3))`,
			vars:     []any{true, "acct", accountProviderPassword},
		},
		{
			name: "tuple IN list and tuple NOT IN subquery",
			build: func(db *gorm.DB) *gorm.DB {
				retained := newSubquery(db).Model(&databaseAccountRecord{}).Select("tenant_id", "account_id").Where(clause.Neq{Column: "account_id", Value: nil})
				return db.Where(accountKeyValues([][]any{{"t1", "a1"}, {"t2", "a2"}}), notInSubquery(accountKeyColumns, retained)).Delete(&passwordCredentialRecord{})
			},
			sqlite:   "DELETE FROM `password_credentials` WHERE (`tenant_id`,`account_id`) IN ((?,?),(?,?)) AND (`tenant_id`,`account_id`) NOT IN (SELECT `tenant_id`,`account_id` FROM `accounts` WHERE `account_id` IS NOT NULL)",
			postgres: `DELETE FROM "password_credentials" WHERE ("tenant_id","account_id") IN (($1,$2),($3,$4)) AND ("tenant_id","account_id") NOT IN (SELECT "tenant_id","account_id" FROM "accounts" WHERE "account_id" IS NOT NULL)`,
			vars:     []any{"t1", "a1", "t2", "a2"},
		},
		{
			name: "tuple IN subquery",
			build: func(db *gorm.DB) *gorm.DB {
				evidence := newSubquery(db).Model(&databaseAccountChallengeRecord{}).Select("tenant_id", "account_id").Where(clause.Lte{Column: "expires_unix", Value: int64(7)})
				var accounts []databaseAccountRecord
				return db.Where(clause.Eq{Column: "account_state", Value: accountStatePendingVerification}, inSubquery(accountKeyColumns, evidence)).Find(&accounts)
			},
			sqlite:   "SELECT * FROM `accounts` WHERE `account_state` = ? AND (`tenant_id`,`account_id`) IN (SELECT `tenant_id`,`account_id` FROM `account_challenges` WHERE `expires_unix` <= ?)",
			postgres: `SELECT * FROM "accounts" WHERE "account_state" = $1 AND ("tenant_id","account_id") IN (SELECT "tenant_id","account_id" FROM "account_challenges" WHERE "expires_unix" <= $2)`,
			vars:     []any{accountStatePendingVerification, int64(7)},
		},
	}
	for dialect, db := range structuredSubqueryDialects(t) {
		for _, testCase := range cases {
			t.Run(dialect+"/"+testCase.name, func(t *testing.T) {
				statement := testCase.build(db)
				if statement.Error != nil {
					t.Fatal(statement.Error)
				}
				expected := testCase.sqlite
				if dialect == "postgres" {
					expected = testCase.postgres
				}
				if rendered := strings.TrimSpace(statement.Statement.SQL.String()); rendered != expected {
					t.Fatalf("rendered SQL\n got: %s\nwant: %s", rendered, expected)
				}
				if len(statement.Statement.Vars) != len(testCase.vars) {
					t.Fatalf("vars=%v want %v", statement.Statement.Vars, testCase.vars)
				}
				for index, value := range testCase.vars {
					if statement.Statement.Vars[index] != value {
						t.Fatalf("var %d=%v want %v", index, statement.Statement.Vars[index], value)
					}
				}
			})
		}
	}
}
