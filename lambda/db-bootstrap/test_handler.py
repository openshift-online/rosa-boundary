"""
Tests for the db-bootstrap Lambda handler.

Contract tests against the invocation payload shape and the lock semantics —
the surface Terraform depends on. The SQL-application path is exercised
through a fake psycopg connection; the AWS paths through moto.
"""

import json
import os
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

import handler

# boto3 requires a region even under moto.
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_REGION", "us-east-1")


VALID_EVENT = {
    "cluster_name": "rosa-trusted-actions-stage",
    "master_secret_arn": "arn:aws:secretsmanager:us-east-1:150100906299:secret:rds!cluster-abc",
    "lock_table_name": "rosa-trusted-actions-stage-db-bootstrap-locks-us-east-1",
    "db_host": "cluster.abc.us-east-1.rds.amazonaws.com",
    "db_port": "5432",
    "db_name": "trusted_actions",
    "ssl_rootcert_path": "/etc/ssl/certs/rds-global-bundle.pem",
}


@pytest.fixture
def lock_table():
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        table = dynamodb.create_table(
            TableName=VALID_EVENT["lock_table_name"],
            KeySchema=[{"AttributeName": "cluster_name", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "cluster_name", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield table


@pytest.fixture
def secret():
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-east-1")
        client.create_secret(
            Name="rds!cluster-abc",
            SecretString=json.dumps({"username": "postgres", "password": "p@ss'w\"o\\rd"}),
        )
        yield client


def test_request_requires_every_field():
    # ssl_rootcert_path is optional (matches the Go validate): only the
    # identifiers and coordinates are required.
    for field in VALID_EVENT:
        if field == "ssl_rootcert_path":
            continue
        event = {k: v for k, v in VALID_EVENT.items() if k != field}
        with pytest.raises(ValueError, match=field):
            handler.validate_request(event)


def test_handler_returns_identifiers_only(lock_table, secret):
    with patch("handler.apply_bootstrap_sql") as apply:
        result = handler.lambda_handler(dict(VALID_EVENT), None)
    apply.assert_called_once()
    assert result == {
        "cluster_name": "rosa-trusted-actions-stage",
        "db_name": "trusted_actions",
    }


def test_handler_passes_master_dsn_to_sql(lock_table, secret):
    seen = {}

    def fake_apply(dsn):
        seen["dsn"] = dsn

    with patch("handler.apply_bootstrap_sql", side_effect=fake_apply):
        handler.lambda_handler(dict(VALID_EVENT), None)

    dsn = seen["dsn"]
    assert "host=cluster.abc.us-east-1.rds.amazonaws.com" in dsn
    assert "user=postgres" in dsn
    assert "sslmode=verify-full" in dsn
    # The RDS-generated password with quotes/backslashes survives composition.
    assert "password=p@ss'w\"o\\rd" in dsn
    # The invocation input's ssl_rootcert_path is honored.
    assert "sslrootcert=/etc/ssl/certs/rds-global-bundle.pem" in dsn


def test_dsn_defaults_to_vendored_bundle(lock_table, secret):
    seen = {}

    def fake_apply(dsn):
        seen["dsn"] = dsn

    event = {k: v for k, v in VALID_EVENT.items() if k != "ssl_rootcert_path"}
    with patch("handler.apply_bootstrap_sql", side_effect=fake_apply):
        handler.lambda_handler(event, None)

    assert f"sslrootcert={handler._VENDORED_RDS_BUNDLE}" in seen["dsn"]


def test_lock_prevents_concurrent_bootstrap(lock_table, secret):
    handler.acquire_lock(VALID_EVENT)
    with pytest.raises(RuntimeError, match="holds the lock"):
        handler.acquire_lock(VALID_EVENT)


def test_failed_bootstrap_releases_lock(lock_table, secret):
    with patch("handler.apply_bootstrap_sql", side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError, match="boom"):
            handler.lambda_handler(dict(VALID_EVENT), None)
    # Lock released: a re-run (SQL is idempotent) may proceed.
    handler.acquire_lock(VALID_EVENT)


def test_lock_release_leaves_no_item(lock_table):
    handler.acquire_lock(VALID_EVENT)
    handler.release_lock(VALID_EVENT)
    items = lock_table.scan()["Items"]
    assert items == []


def test_bad_secret_fails_and_releases_lock(lock_table):
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-east-1")
        client.create_secret(Name="rds!cluster-abc", SecretString="not json")
        with pytest.raises(RuntimeError, match="parsing the master secret"):
            handler.lambda_handler(dict(VALID_EVENT), None)
    items = lock_table.scan()["Items"]
    assert items == []


def test_missing_secret_fails_and_releases_lock(lock_table):
    with pytest.raises(RuntimeError, match="fetching the master secret"):
        handler.lambda_handler(dict(VALID_EVENT), None)
    items = lock_table.scan()["Items"]
    assert items == []


def test_sql_phases_and_postconditions(monkeypatch):
    conn = MagicMock()
    cursor = MagicMock()
    conn.__enter__ = MagicMock(return_value=conn)
    conn.__exit__ = MagicMock(return_value=False)
    cursor.__enter__ = MagicMock(return_value=cursor)
    cursor.__exit__ = MagicMock(return_value=False)
    conn.cursor.return_value = cursor
    monkeypatch.setattr(
        handler.psycopg, "connect", MagicMock(return_value=conn)
    )
    handler.apply_bootstrap_sql("dsn")
    executed = [c.args[0] for c in cursor.execute.call_args_list]
    # Phase order: bootstrap.sql, database ownership transfer, bootstrap2.sql,
    # then the five post-conditions.
    assert executed[0].startswith("-- Bootstrap SQL (phase 1)")
    assert "ALTER DATABASE %I OWNER TO trusted_actions_app" in executed[1]
    assert executed[2].startswith("-- Bootstrap SQL (phase 2)")
    assert len(executed) == 3 + len(handler._POST_CONDITIONS)
    assert all(c.args[1] == ("trusted_actions_app",) for c in cursor.execute.call_args_list[3:])


def test_postcondition_failure_raises():
    conn = MagicMock()
    cursor = MagicMock()
    conn.__enter__ = MagicMock(return_value=conn)
    conn.__exit__ = MagicMock(return_value=False)
    cursor.__enter__ = MagicMock(return_value=cursor)
    cursor.__exit__ = MagicMock(return_value=False)
    conn.cursor.return_value = cursor
    cursor.fetchone.return_value = (False,)
    with patch("handler.psycopg.connect", return_value=conn):
        with pytest.raises(RuntimeError, match="post-condition failed"):
            handler.apply_bootstrap_sql("dsn")
