# Trusted Actions

The Trusted Actions service: a regional Go API that executes pre-approved AWS actions on ROSA clusters, with an Aurora PostgreSQL store. This glossary pins the language used across its code, Terraform, and docs.

## Language

### Database access

**Backend**:
The database product the store runs on: SQLite for unit tests and local development without a database service; PostgreSQL (Aurora) for deployed environments and, through LocalStack, integration tests. The same store contract runs on both.
_Avoid_: engine, driver, DB type

**Application user**:
The single IAM-authenticated database user (`trusted_actions_app`) that owns the application schema and performs both migrations and DML.
_Avoid_: app user vs migrator split, service user

**Master user**:
The RDS-created cluster admin (`trusted_actions`), password-based via Secrets Manager, reserved for bootstrap and break-glass. Never used by the service at runtime.
_Avoid_: admin user, superuser

**IAM authentication**:
The only runtime database authentication mode: a 15-minute SigV4 token minted per physical connection and used as the password. The service has no password-based database code path.
_Avoid_: token auth, RDS auth, dual mode

**Master secret**:
The RDS-managed Secrets Manager secret holding the master user password, rotated by RDS. Distinct from the application secret (`APP_NAME/ta`) holding OCM and Backplane credentials.
_Avoid_: DB secret, the DB password

**Bootstrap**:
The idempotent one-off that creates the application user, grants it `rds_iam`, and assigns schema privileges, executed with the master secret during deployment — not by the service at runtime.

### Environments

**LocalStack**:
The RDS-shaped local and CI environment: the daily-driver database and credential provider, exercising the same IAM token path as production. Differences from production (static credentials, disabled TLS, dynamic port) are resolved outside the application via environment variables.
_Avoid_: local postgres, mock AWS
