"""
AWS Lambda handler for applying the trusted-actions database bootstrap.

Invoked by Terraform through aws_lambda_invocation. Mirrors the Go
db-bootstrap-orchestrator: fetches the cluster's RDS-managed master secret
with the function's own role, composes the master DSN, applies the
idempotent bootstrap SQL through the function's VPC attachment, and fails
the invocation — and therefore the apply — when the bootstrap fails.

The master secret is fetched at runtime into memory only, used for one
connection, and never logged, persisted, or returned. The invocation input
and result carry identifiers and coordinates only.

A single-run lock (conditional DynamoDB put + delete) makes retried or
interrupted applies fail loudly instead of running overlapping bootstraps.
"""

import json
import logging
import os
import time
from typing import Any, Dict

import boto3
import psycopg
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Bounds one invocation end to end: secret fetch and SQL application.
# Lambda's own timeout is set at or above this (Terraform sets 900s, the
# maximum). The bootstrap is a handful of SQL statements; anything longer
# is treated as stuck.
# Invoked by Terraform through aws_lambda_invocation on the managed
# python3.11 runtime — zip deployment package, not a container image (see
# the Makefile's package target).
INVOCATION_TIMEOUT_SECONDS = 15 * 60

# Bounds the initial connection attempt so a stalled PostgreSQL cannot hold
# the invocation; the statement timeout below governs everything after it.
CONNECT_TIMEOUT_SECONDS = 30

# The single database role the application authenticates as. Matches the
# role the bootstrap SQL creates.
APP_ROLE_NAME = "trusted_actions_app"

# Lock item TTL — epoch seconds. A backstop for locks whose holder died
# before releasing, not a correctness mechanism (acquire still respects an
# unexpired item).
LOCK_TTL_SECONDS = 60 * 60

# Connection-statement timeout for the SQL phases; a DO block over a large
# schema is the only statement that could plausibly run long.
STATEMENT_TIMEOUT_MS = 10 * 60 * 1000

# The bootstrap SQL and the RDS CA bundle travel inside the deployment
# package next to the handler; __file__ is where Lambda unpacks the zip.
_HERE = os.path.dirname(__file__)
_SQL_DIR = _HERE
_VENDORED_RDS_BUNDLE = os.path.join(_HERE, "rds-global-bundle.pem")

# Server-side identifier quoting, exactly what PostgreSQL itself uses —
# the Python equivalent of the Go bootstrap's format(... %I) DO block.
_DB_OWNER_TRANSFER = """
DO $$BEGIN
    EXECUTE format('ALTER DATABASE %I OWNER TO """ + APP_ROLE_NAME + """', current_database());
END$$;
"""

# Post-conditions: the role exists, can log in, holds rds_iam and CREATEDB,
# and owns the current database. Asserted rather than assumed so a partial
# bootstrap fails loudly instead of leaving a half-prepared database behind.
_POST_CONDITIONS = [
    ("role exists", "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)"),
    ("role can log in", "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s"),
    ("rds_iam membership", "SELECT pg_has_role(%s, 'rds_iam', 'MEMBER')"),
    ("CREATEDB attribute", "SELECT rolcreatedb FROM pg_roles WHERE rolname = %s"),
    (
        "database ownership",
        "SELECT pg_catalog.pg_get_userbyid(datdba) = %s "
        "FROM pg_database WHERE datname = current_database()",
    ),
]


def validate_request(req: Dict[str, Any]) -> None:
    """Reject an invocation payload missing identifiers or coordinates.

    Never touches secret values: the payload carries the secret's ARN, not
    its value.
    """
    for field in (
        "cluster_name",
        "master_secret_arn",
        "lock_table_name",
        "db_host",
        "db_port",
        "db_name",
    ):
        if not req.get(field):
            raise ValueError(f"invalid bootstrap invocation request: {field} is required")


def fetch_master_secret(secret_arn: str) -> Dict[str, str]:
    """Fetch and parse the RDS-managed master secret JSON.

    The value exists in this function's memory only, for one connection.
    Never logged or returned.
    """
    client = boto3.client("secretsmanager")
    try:
        out = client.get_secret_value(SecretId=secret_arn)
    except ClientError as err:
        raise RuntimeError(f"fetching the master secret {secret_arn}: {err}") from err
    try:
        secret = json.loads(out["SecretString"])
    except (KeyError, json.JSONDecodeError) as err:
        raise RuntimeError(
            "parsing the master secret as JSON (is it the raw RDS master secret?)"
        ) from err
    if not secret.get("username") or not secret.get("password"):
        raise RuntimeError("master secret is missing username or password")
    return secret


def master_dsn(secret: Dict[str, str], req: Dict[str, Any]) -> str:
    """Compose the master keyword/value DSN.

    Keyword/value form, not a URL: single quotes, backslashes, or spaces in
    the RDS-generated password break any shell-quoted URL form. psycopg
    parses the keyword/value form the same way pgx does.
    """
    return " ".join(
        [
            f"host={req['db_host']}",
            f"port={req['db_port']}",
            f"dbname={req['db_name']}",
            f"user={secret['username']}",
            f"password={secret['password']}",
            "sslmode=verify-full",
            f"sslrootcert={req.get('ssl_rootcert_path') or _VENDORED_RDS_BUNDLE}",
        ]
    )


def apply_bootstrap_sql(dsn: str) -> None:
    """Apply the bootstrap SQL phases in order, then assert post-conditions.

    Phase order (all idempotent, safe to re-run in this sequence):
      1. bootstrap.sql — create the application role, grant rds_iam,
         CREATEDB, and master membership (the later transfers need both).
      2. database-level ownership transfer — must come before the schema
         transfer: ALTER SCHEMA ... OWNER requires the new owner to hold
         CREATE on the database, which database ownership confers and a
         fresh role lacks.
      3. bootstrap2.sql — schema and legacy-object ownership transfers.

    Connection errors are reported without the DSN or driver text: both
    carry master credentials that must not reach the logs.
    """
    with open(os.path.join(_SQL_DIR, "bootstrap.sql"), encoding="utf-8") as f:
        bootstrap_sql = f.read()
    with open(os.path.join(_SQL_DIR, "bootstrap2.sql"), encoding="utf-8") as f:
        bootstrap_sql2 = f.read()

    try:
        with psycopg.connect(
            dsn,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(bootstrap_sql)
                cur.execute(_DB_OWNER_TRANSFER)
                cur.execute(bootstrap_sql2)
                for name, query in _POST_CONDITIONS:
                    cur.execute(query, (APP_ROLE_NAME,))
                    if not cur.fetchone()[0]:
                        raise RuntimeError(f"bootstrap post-condition failed: {name}")
    except psycopg.OperationalError as err:
        # Suppress driver text: the error may echo the connection string.
        raise RuntimeError(
            "connecting with master credentials: invalid or unreachable DSN "
            "(details suppressed — the DSN carries master credentials)"
        ) from err
    except psycopg.Error as err:
        raise RuntimeError(f"applying bootstrap SQL: {err}") from err


def acquire_lock(req: Dict[str, Any]) -> None:
    """Conditionally put the lock item; an existing item is a hard error.

    The single conditional: the lock must not already exist. The loser of a
    retried or interrupted apply fails the invocation instead of silently
    running overlapping bootstraps.
    """


    client = boto3.client("dynamodb")
    try:
        client.put_item(
            TableName=req["lock_table_name"],
            Item={
                "cluster_name": {"S": req["cluster_name"]},
                "expires_at": {
                    "N": str(int(time.time()) + LOCK_TTL_SECONDS)
                },
            },
            ConditionExpression="attribute_not_exists(#k)",
            ExpressionAttributeNames={"#k": "cluster_name"},
        )
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise RuntimeError(
                f"another bootstrap run holds the lock for cluster "
                f"{req['cluster_name']} (table {req['lock_table_name']})"
            ) from err
        raise RuntimeError(
            f"acquiring bootstrap lock in table {req['lock_table_name']}: {err}"
        ) from err
    logger.info("acquired bootstrap lock for cluster %s", req["cluster_name"])


def release_lock(req: Dict[str, Any]) -> None:
    """Delete the lock item. Best effort on error paths.

    Release runs only when the invocation's outcome is confirmed inside the
    function (success, or a bootstrap failure it observed itself — the SQL
    is idempotent, so a re-run is safe). It deliberately does NOT run when
    the outcome is uncertain: the lock stays held so the next apply fails
    loudly. If the delete fails, the item expires via TTL and the operator
    runbook covers manual deletion.
    """
    client = boto3.client("dynamodb")
    try:
        client.delete_item(
            TableName=req["lock_table_name"],
            Key={"cluster_name": {"S": req["cluster_name"]}},
        )
    except ClientError as err:
        logger.warning(
            "failed to release bootstrap lock for cluster %s (TTL expires it): %s",
            req["cluster_name"],
            err,
        )


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, str]:
    validate_request(event)

    acquire_lock(event)
    try:
        secret = fetch_master_secret(event["master_secret_arn"])
        apply_bootstrap_sql(master_dsn(secret, event))
    except Exception:
        # A failed bootstrap is a confirmed outcome: the SQL errored or the
        # connection was refused. The SQL is idempotent, so a re-run from a
        # clean slate is safe. Release the lock and fail the apply.
        release_lock(event)
        raise

    release_lock(event)
    logger.info(
        "database bootstrap of %s/%s complete (idempotent — safe to re-run)",
        event["cluster_name"],
        event["db_name"],
    )
    # Identifiers only — never the secret or DSN.
    return {"cluster_name": event["cluster_name"], "db_name": event["db_name"]}
