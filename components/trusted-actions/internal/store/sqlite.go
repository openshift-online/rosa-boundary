package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"
	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store using a SQLite database. Intended for local
// development and testing; use PostgresStore for production deployments.
type SQLiteStore struct {
	*sqlStore
}

var _ Store = (*SQLiteStore)(nil)

func NewSQLiteStore(ctx context.Context, dsn string, logger *logrus.Logger) (*SQLiteStore, error) {
	if dsn == "" {
		dsn = "trusted_actions.db"
		logger.Warn("DATABASE_URL not set, using local file 'trusted_actions.db' — data will be lost in ephemeral environments")
	}

	db, err := sqlx.Open("sqlite", withSQLitePragmas(dsn, map[string]string{
		"_journal_mode": "WAL",
		"_foreign_keys": "on",
		"_busy_timeout": "5000",
	}))
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// SQLite: single connection avoids "database is locked" on file-backed DBs
	// and prevents :memory: from splitting across pool connections.
	db.SetMaxOpenConns(1)

	if err := openSQLStore(ctx, db, "sqlite", logger); err != nil {
		return nil, err
	}

	logger.Info("SQLite database initialized")

	return &SQLiteStore{sqlStore: &sqlStore{db: db, logger: logger}}, nil
}

func withSQLitePragmas(dsn string, pragmas map[string]string) string {
	sep := "?"
	if strings.ContainsRune(dsn, '?') {
		sep = "&"
	}
	for k, v := range pragmas {
		if !strings.Contains(dsn, k+"=") {
			dsn += sep + k + "=" + v
			sep = "&"
		}
	}
	return dsn
}
