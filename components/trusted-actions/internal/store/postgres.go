package store

import (
	"context"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/sirupsen/logrus"
)

// PostgresStore implements Store using a PostgreSQL database. Suitable for
// local testing against a real Postgres instance and for production deployments
// on AWS RDS or Aurora PostgreSQL.
type PostgresStore struct {
	*sqlStore
}

var _ Store = (*PostgresStore)(nil)

// PostgresConfig holds pool-tuning settings for the PostgresStore.
type PostgresConfig struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

func NewPostgresStore(ctx context.Context, dsn string, cfg PostgresConfig, logger *logrus.Logger) (*PostgresStore, error) {
	db, err := sqlx.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening postgres database: %w", err)
	}

	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}

	if err := openSQLStore(ctx, db, "postgres", logger); err != nil {
		return nil, err
	}

	logger.Info("PostgreSQL database initialized")

	return newPostgresStore(db, logger), nil
}

// newPostgresStore wraps an opened, migrated pool in the shared store using
// Postgres row types and dialect. Both constructors use it.
func newPostgresStore(db *sqlx.DB, logger *logrus.Logger) *PostgresStore {
	return &PostgresStore{sqlStore: &sqlStore{db: db, logger: logger, dialect: sqlDialect{postgres: true}}}
}
