package authkit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	githubTransactionTTL      = 5 * time.Minute
	githubTransactionCapacity = 4096
	githubStoreErrorPrefix    = "github_login_store"
)

var (
	ErrGitHubStateInvalid = errors.New("invalid_state")
	ErrGitHubStoreFull    = errors.New("github_login_capacity")
)

type githubOperation string

const (
	githubSessionLogin      githubOperation = "session"
	githubAccountLink       githubOperation = "link"
	githubOAuthContinuation githubOperation = "oauth"
)

type githubTransaction struct {
	StateHash     string `gorm:"primaryKey"`
	BrowserHash   string
	TenantID      string
	ClientID      string
	RedirectURI   string
	Verifier      string
	CreatedAtUnix int64
	ExpiresAtUnix int64 `gorm:"index"`
	Operation     githubOperation
	AccountID     string
	OAuthRequest  string
	ReturnTo      string
	PopupOrigin   string
	Correlation   string
}

func (githubTransaction) TableName() string { return "github_login_transactions" }

// GitHubTransactionStore atomically consumes browser-bound login transactions.
// Google and GitHub share capacity and the existing table. Each provider uses
// a distinct operation and state hash namespace.
type GitHubTransactionStore interface {
	create(context.Context, githubTransaction) error
	claim(context.Context, string, string, int64) (githubTransaction, error)
	CleanupExpired(context.Context, int64) error
}

type memoryGitHubTransactions struct {
	mutex        sync.Mutex
	transactions map[string]githubTransaction
}

// NewMemoryGitHubTransactionStore constructs a bounded, five-minute transaction store.
func NewMemoryGitHubTransactionStore() GitHubTransactionStore {
	return &memoryGitHubTransactions{transactions: make(map[string]githubTransaction)}
}

func (store *memoryGitHubTransactions) create(ctx context.Context, transaction githubTransaction) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("github_login_store.create: %w", err)
	}
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for key, pending := range store.transactions {
		if pending.ExpiresAtUnix <= transaction.CreatedAtUnix {
			delete(store.transactions, key)
		}
	}
	tenantCount := 0
	for _, pending := range store.transactions {
		if pending.TenantID == transaction.TenantID {
			tenantCount++
		}
	}
	if tenantCount >= transientTenantCapacity || len(store.transactions) >= githubTransactionCapacity {
		return ErrGitHubStoreFull
	}
	if _, exists := store.transactions[transaction.StateHash]; exists {
		return ErrGitHubStateInvalid
	}
	store.transactions[transaction.StateHash] = transaction
	return nil
}

func (store *memoryGitHubTransactions) claim(ctx context.Context, stateHash, browserHash string, now int64) (githubTransaction, error) {
	if err := ctx.Err(); err != nil {
		return githubTransaction{}, fmt.Errorf("github_login_store.claim: %w", err)
	}
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for key, pending := range store.transactions {
		if pending.ExpiresAtUnix <= now {
			delete(store.transactions, key)
		}
	}
	transaction, exists := store.transactions[stateHash]
	if !exists || transaction.BrowserHash != browserHash {
		return githubTransaction{}, ErrGitHubStateInvalid
	}
	delete(store.transactions, stateHash)
	if transaction.ExpiresAtUnix <= now {
		return githubTransaction{}, ErrGitHubStateInvalid
	}
	return transaction, nil
}

type databaseGitHubTransactions struct{ db *gorm.DB }

// NewDatabaseGitHubTransactionStore uses the configured SQLite or PostgreSQL database.
func NewDatabaseGitHubTransactionStore(ctx context.Context, databaseURL string) (GitHubTransactionStore, error) {
	database, _, err := openDatabase(ctx, databaseURL, githubStoreErrorPrefix)
	if err != nil {
		return nil, err
	}
	return &databaseGitHubTransactions{db: database}, nil
}

func (store *databaseGitHubTransactions) create(ctx context.Context, transaction githubTransaction) error {
	var capacityErr error
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, githubStoreErrorPrefix); err != nil {
			return err
		}
		if transaction.AccountID != "" {
			if err := lockActiveAccount(ctx, tx, transaction.TenantID, transaction.AccountID); err != nil {
				return err
			}
		}
		if err := tx.Where(clause.Lte{Column: "expires_at_unix", Value: transaction.CreatedAtUnix}).Delete(&githubTransaction{}).Error; err != nil {
			return err
		}
		capacityErr = checkTransientCapacity(tx, &githubTransaction{}, transaction.TenantID, transientTenantCapacity, githubTransactionCapacity)
		if errors.Is(capacityErr, ErrTransientCapacity) {
			return nil
		}
		if capacityErr != nil {
			return capacityErr
		}
		return tx.Create(&transaction).Error
	})
	if err != nil {
		return fmt.Errorf("github_login_store.create: %w", err)
	}
	if capacityErr != nil {
		return ErrGitHubStoreFull
	}
	return nil
}

func (store *databaseGitHubTransactions) claim(ctx context.Context, stateHash, browserHash string, now int64) (githubTransaction, error) {
	if err := store.CleanupExpired(ctx, now); err != nil {
		return githubTransaction{}, err
	}
	var transaction githubTransaction
	query := store.db.WithContext(ctx).Where(clause.Eq{Column: "state_hash", Value: stateHash}, clause.Eq{Column: "browser_hash", Value: browserHash}, clause.Gt{Column: "expires_at_unix", Value: now})
	if err := query.Take(&transaction).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return githubTransaction{}, ErrGitHubStateInvalid
		}
		return githubTransaction{}, fmt.Errorf("github_login_store.read: %w", err)
	}
	result := store.db.WithContext(ctx).Where(clause.Eq{Column: "state_hash", Value: stateHash}, clause.Eq{Column: "browser_hash", Value: browserHash}, clause.Gt{Column: "expires_at_unix", Value: now}).Delete(&githubTransaction{})
	if result.Error != nil {
		return githubTransaction{}, fmt.Errorf("github_login_store.claim: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return githubTransaction{}, ErrGitHubStateInvalid
	}
	return transaction, nil
}

func (store *memoryGitHubTransactions) CleanupExpired(ctx context.Context, nowUnix int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for key, pending := range store.transactions {
		if pending.ExpiresAtUnix <= nowUnix {
			delete(store.transactions, key)
		}
	}
	return nil
}
func (store *databaseGitHubTransactions) CleanupExpired(ctx context.Context, nowUnix int64) error {
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockTransientCapacity(tx, githubStoreErrorPrefix); err != nil {
			return err
		}
		return tx.Where(clause.Lte{Column: "expires_at_unix", Value: nowUnix}).Delete(&githubTransaction{}).Error
	})
	if err != nil {
		return fmt.Errorf("github_login_store.cleanup: %w", err)
	}
	return nil
}
