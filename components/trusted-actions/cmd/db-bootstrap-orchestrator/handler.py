"""Bootstrap Trusted Actions Aurora databases using a direct PostgreSQL connection."""

from __future__ import annotations

import json
import logging
import re
import ssl
import time
from pathlib import Path
from typing import Any

import pg8000.dbapi


LOGGER = logging.getLogger()
LOCK_KEY = "cluster_name"
LOCK_TTL = "expires_at"
LOCK_TTL_SECONDS = 60 * 60
SQL_DIR = Path(__file__).resolve().parent
RDS_CA_PATH = SQL_DIR / "rds-global-bundle.pem"
DOLLAR_QUOTE = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")

POSTCONDITIONS = (
    (
        "role exists",
        "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = 'trusted_actions_app')",
    ),
    (
        "role can log in",
        "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'trusted_actions_app'",
    ),
    (
        "rds_iam membership",
        "SELECT pg_has_role('trusted_actions_app', 'rds_iam', 'MEMBER')",
    ),
    (
        "CREATEDB attribute",
        "SELECT rolcreatedb FROM pg_roles WHERE rolname = 'trusted_actions_app'",
    ),
    (
        "database ownership",
        "SELECT pg_catalog.pg_get_userbyid(datdba) = 'trusted_actions_app' FROM pg_database WHERE datname = current_database()",
    ),
)


def _dynamodb_client() -> Any:
    import boto3

    return boto3.client("dynamodb")


def _secrets_manager_client() -> Any:
    import boto3

    return boto3.client("secretsmanager")


def split_sql_statements(sql: str) -> list[str]:
    """Split PostgreSQL scripts at semicolons outside quoted/commented text."""
    statements: list[str] = []
    start = 0
    index = 0
    state = "normal"
    dollar_tag = ""
    block_depth = 0

    while index < len(sql):
        char = sql[index]
        next_char = sql[index + 1] if index + 1 < len(sql) else ""

        if state == "normal":
            if char == "-" and next_char == "-":
                state = "line_comment"
                index += 2
                continue
            if char == "/" and next_char == "*":
                state = "block_comment"
                block_depth = 1
                index += 2
                continue
            if char == "'":
                state = "single_quote"
                index += 1
                continue
            if char == '"':
                state = "double_quote"
                index += 1
                continue
            if char == "$":
                match = DOLLAR_QUOTE.match(sql, index)
                if match:
                    dollar_tag = match.group(0)
                    state = "dollar_quote"
                    index = match.end()
                    continue
            if char == ";":
                statement = sql[start:index].strip()
                if statement:
                    statements.append(statement)
                start = index + 1
        elif state == "line_comment":
            if char == "\n":
                state = "normal"
        elif state == "block_comment":
            if char == "/" and next_char == "*":
                block_depth += 1
                index += 2
                continue
            if char == "*" and next_char == "/":
                block_depth -= 1
                index += 2
                if block_depth == 0:
                    state = "normal"
                continue
        elif state == "single_quote":
            if char == "\\":
                index += 2
                continue
            if char == "'":
                if next_char == "'":
                    index += 2
                    continue
                state = "normal"
        elif state == "double_quote":
            if char == '"':
                if next_char == '"':
                    index += 2
                    continue
                state = "normal"
        elif state == "dollar_quote" and sql.startswith(dollar_tag, index):
            index += len(dollar_tag)
            state = "normal"
            continue

        index += 1

    if state in {"single_quote", "double_quote", "block_comment", "dollar_quote"}:
        raise ValueError(f"unterminated PostgreSQL {state.replace('_', ' ')}")

    statement = sql[start:].strip()
    if statement:
        statements.append(statement)
    return statements


def _validate_request(event: Any) -> dict[str, str]:
    required = (
        "cluster_name",
        "master_secret_arn",
        "lock_table_name",
        "db_host",
        "db_port",
        "db_name",
    )
    if not isinstance(event, dict):
        raise ValueError("invocation input must be an object")

    request: dict[str, str] = {}
    for field in required:
        value = event.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"invocation input requires non-empty {field}")
        request[field] = value

    try:
        port = int(request["db_port"])
    except ValueError:
        raise ValueError("invocation input db_port must be an integer") from None
    if not 1 <= port <= 65535:
        raise ValueError("invocation input db_port must be between 1 and 65535")

    return request


def _acquire_lock(dynamodb: Any, request: dict[str, str]) -> None:
    table = request["lock_table_name"]
    cluster = request["cluster_name"]
    now = int(time.time())
    try:
        dynamodb.put_item(
            TableName=table,
            Item={
                LOCK_KEY: {"S": cluster},
                LOCK_TTL: {"N": str(now + LOCK_TTL_SECONDS)},
            },
            ConditionExpression="attribute_not_exists(#k) OR #ttl <= :now",
            ExpressionAttributeNames={"#k": LOCK_KEY, "#ttl": LOCK_TTL},
            ExpressionAttributeValues={":now": {"N": str(now)}},
        )
    except Exception as error:
        response = getattr(error, "response", {})
        code = response.get("Error", {}).get("Code")
        if code == "ConditionalCheckFailedException":
            raise RuntimeError(
                f"another bootstrap run holds an unexpired lock for cluster {cluster} (table {table})"
            ) from error
        raise RuntimeError(f"acquiring bootstrap lock in table {table}: {error}") from error
    LOGGER.info("acquired bootstrap lock for cluster %s", cluster)


def _release_lock(dynamodb: Any, request: dict[str, str]) -> None:
    try:
        dynamodb.delete_item(
            TableName=request["lock_table_name"],
            Key={LOCK_KEY: {"S": request["cluster_name"]}},
        )
    except Exception as error:  # Best effort; the table TTL is the backstop.
        LOGGER.warning(
            "failed to release bootstrap lock for cluster %s (it will expire by TTL; see the operator runbook): %s",
            request["cluster_name"],
            error,
        )
    else:
        LOGGER.info("released bootstrap lock for cluster %s", request["cluster_name"])


def _connect(secrets_manager: Any, request: dict[str, str]) -> Any:
    try:
        response = secrets_manager.get_secret_value(SecretId=request["master_secret_arn"])
    except Exception as error:
        raise RuntimeError(
            f"fetching the RDS-managed master secret {request['master_secret_arn']} failed"
        ) from error

    secret_json = response.get("SecretString")
    if not isinstance(secret_json, str) or not secret_json:
        raise RuntimeError("the RDS-managed master secret did not contain a SecretString")

    try:
        credentials = json.loads(secret_json)
    except json.JSONDecodeError:
        raise RuntimeError("the RDS-managed master secret was not valid JSON") from None
    if not isinstance(credentials, dict):
        raise RuntimeError("the RDS-managed master secret was not a JSON object")

    username = credentials.get("username")
    password = credentials.get("password")
    if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
        raise RuntimeError("the RDS-managed master secret is missing username or password")

    connection = None
    try:
        connection = pg8000.dbapi.connect(
            user=username,
            password=password,
            host=request["db_host"],
            port=int(request["db_port"]),
            database=request["db_name"],
            ssl_context=ssl.create_default_context(cafile=str(RDS_CA_PATH)),
            timeout=30,
        )
        # ALTER DATABASE is prohibited inside a transaction block. Each
        # statement commits independently, matching the existing phase semantics.
        connection.autocommit = True
    except Exception:
        if connection is not None:
            _close_connection(connection)
        raise RuntimeError("connecting to Aurora with the RDS master secret failed") from None

    return connection


def _quote_identifier(value: str) -> str:
    """Quote a PostgreSQL identifier, escaping embedded double quotes."""
    return '"' + value.replace('"', '""') + '"'


def _script_statements(filename: str) -> list[str]:
    return split_sql_statements((SQL_DIR / filename).read_text(encoding="utf-8"))


def _bootstrap(connection: Any, db_name: str) -> None:
    cursor = connection.cursor()
    try:
        # Preserve the canonical SQL and original phase ordering: the role and
        # grants, database ownership, then schema and legacy-object ownership.
        for statement in _script_statements("bootstrap.sql"):
            cursor.execute(statement)

        cursor.execute(
            f"ALTER DATABASE {_quote_identifier(db_name)} OWNER TO trusted_actions_app"
        )

        for statement in _script_statements("bootstrap2.sql"):
            cursor.execute(statement)

        for name, query in POSTCONDITIONS:
            cursor.execute(query)
            result = cursor.fetchone()
            if result is None or len(result) != 1 or result[0] is not True:
                raise RuntimeError(f"bootstrap post-condition failed: {name}")
    finally:
        try:
            cursor.close()
        except Exception:
            LOGGER.warning("failed to close the bootstrap database cursor")


def _close_connection(connection: Any) -> None:
    try:
        connection.close()
    except Exception:
        LOGGER.warning("failed to close the bootstrap database connection")


def lambda_handler(event: Any, context: Any) -> dict[str, str]:
    del context  # The Lambda's 900-second timeout bounds the whole invocation.
    request = _validate_request(event)
    dynamodb = _dynamodb_client()
    secrets_manager = _secrets_manager_client()

    _acquire_lock(dynamodb, request)
    connection = None
    try:
        connection = _connect(secrets_manager, request)
        _bootstrap(connection, request["db_name"])
    except Exception:
        if connection is not None:
            _close_connection(connection)
        # A returned SQL/API error is a confirmed outcome. The SQL is
        # idempotent, so retrying after lock release is safe. A hard Lambda
        # termination never reaches this block and leaves the lock for TTL.
        _release_lock(dynamodb, request)
        raise

    _close_connection(connection)
    _release_lock(dynamodb, request)
    LOGGER.info(
        "database bootstrap of %s/%s complete (idempotent — safe to re-run)",
        request["cluster_name"],
        request["db_name"],
    )
    return {"cluster_name": request["cluster_name"], "db_name": request["db_name"]}
