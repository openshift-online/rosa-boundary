import json
import ssl
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

# Handler tests mock the database connection; no deployed driver is needed here.
pg8000 = types.ModuleType("pg8000")
pg8000.dbapi = types.ModuleType("pg8000.dbapi")
pg8000.dbapi.connect = None
sys.modules["pg8000"] = pg8000
sys.modules["pg8000.dbapi"] = pg8000.dbapi

import handler

# The handler's SQL files are packaged beside it in Lambda; unit tests use the
# canonical source SQL rather than a generated deployment directory.
handler.SQL_DIR = (
    Path(__file__).resolve().parents[2]
    / "internal"
    / "store"
    / "migrations"
    / "postgres"
)


class ApiError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeDynamoDB:
    def __init__(self, put_error=None, delete_error=None, existing_expiration=None):
        self.put_error = put_error
        self.delete_error = delete_error
        self.existing_expiration = existing_expiration
        self.puts = []
        self.deletes = []

    def put_item(self, **kwargs):
        self.puts.append(kwargs)
        if self.put_error:
            raise self.put_error
        if self.existing_expiration is not None:
            now = int(kwargs["ExpressionAttributeValues"][":now"]["N"])
            if self.existing_expiration > now:
                raise ApiError("ConditionalCheckFailedException")
        self.existing_expiration = int(kwargs["Item"][handler.LOCK_TTL]["N"])

    def delete_item(self, **kwargs):
        self.deletes.append(kwargs)
        if self.delete_error:
            raise self.delete_error
        self.existing_expiration = None


class FakeSecretsManager:
    def __init__(self, secret=None, error=None):
        self.secret = secret or {"username": "master", "password": "secret-password"}
        self.error = error
        self.calls = []

    def get_secret_value(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return {"SecretString": json.dumps(self.secret)}


class FakeCursor:
    def __init__(self, error=None, postcondition_value=True):
        self.error = error
        self.postcondition_value = postcondition_value
        self.statements = []
        self.current_statement = ""
        self.closed = False

    def execute(self, statement):
        self.statements.append(statement)
        self.current_statement = statement
        if self.error:
            raise self.error

    def fetchone(self):
        return (self.postcondition_value,)

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, error=None, postcondition_value=True, autocommit_error=None):
        self.cursor_instance = FakeCursor(error, postcondition_value)
        self._autocommit = False
        self.autocommit_error = autocommit_error
        self.closed = False

    @property
    def autocommit(self):
        return self._autocommit

    @autocommit.setter
    def autocommit(self, value):
        if self.autocommit_error:
            raise self.autocommit_error
        self._autocommit = value

    def cursor(self):
        return self.cursor_instance

    def close(self):
        self.closed = True


class BootstrapHandlerTests(unittest.TestCase):
    def setUp(self):
        self.event = {
            "cluster_name": "rosa-trusted-actions",
            "master_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:master",
            "lock_table_name": "rosa-trusted-actions-db-bootstrap-locks-us-east-1",
            "db_host": "rosa-trusted-actions.cluster.us-east-1.rds.amazonaws.com",
            "db_port": "5432",
            "db_name": "trusted_actions",
        }
        self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ssl_context_patcher = patch.object(
            handler.ssl, "create_default_context", return_value=self.ssl_context
        )
        self.ssl_context_patcher.start()
        self.addCleanup(self.ssl_context_patcher.stop)

    def test_success_runs_bootstrap_and_returns_identifiers_only(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager()
        connection = FakeConnection()
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect", return_value=connection) as connect,
        ):
            result = handler.lambda_handler(self.event, None)

        self.assertEqual(
            result,
            {"cluster_name": self.event["cluster_name"], "db_name": self.event["db_name"]},
        )
        self.assertEqual(len(dynamodb.puts), 1)
        self.assertEqual(len(dynamodb.deletes), 1)
        self.assertEqual(len(secrets_manager.calls), 1)
        self.assertEqual(
            secrets_manager.calls[0],
            {"SecretId": self.event["master_secret_arn"]},
        )
        connect.assert_called_once()
        connection_args = connect.call_args.kwargs
        self.assertEqual(connection_args["user"], "master")
        self.assertEqual(connection_args["password"], "secret-password")
        self.assertEqual(connection_args["host"], self.event["db_host"])
        self.assertEqual(connection_args["port"], 5432)
        self.assertEqual(connection_args["database"], self.event["db_name"])
        self.assertIsInstance(connection_args["ssl_context"], ssl.SSLContext)
        self.assertEqual(connection_args["ssl_context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(connection_args["ssl_context"].check_hostname)
        self.assertTrue(connection.autocommit)
        self.assertTrue(connection.closed)
        self.assertTrue(connection.cursor_instance.closed)
        sql = "\n".join(connection.cursor_instance.statements)
        self.assertIn('ALTER DATABASE "trusted_actions" OWNER TO trusted_actions_app', sql)
        self.assertIn("GRANT rds_iam TO trusted_actions_app", sql)
        self.assertEqual(
            sum(statement.startswith("SELECT ") for statement in connection.cursor_instance.statements),
            len(handler.POSTCONDITIONS),
        )
        self.assertNotIn("secret-password", json.dumps(result))

    def test_expired_lock_is_replaced_without_waiting_for_dynamodb_ttl(self):
        dynamodb = FakeDynamoDB(existing_expiration=999)
        secrets_manager = FakeSecretsManager()
        connection = FakeConnection()
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect", return_value=connection),
            patch.object(handler.time, "time", return_value=1000),
        ):
            handler.lambda_handler(self.event, None)

        put = dynamodb.puts[0]
        self.assertEqual(
            put["ConditionExpression"],
            "attribute_not_exists(#k) OR #ttl <= :now",
        )
        self.assertEqual(put["ExpressionAttributeValues"], {":now": {"N": "1000"}})
        self.assertEqual(put["Item"][handler.LOCK_TTL], {"N": "4600"})
        self.assertEqual(dynamodb.existing_expiration, None)

    def test_identifier_quoting_escapes_embedded_quotes(self):
        self.assertEqual(
            handler._quote_identifier('db"; DROP DATABASE other; --'),
            '"db""; DROP DATABASE other; --"',
        )

    def test_invalid_request_fails_before_creating_clients(self):
        event = {key: value for key, value in self.event.items() if key != "db_host"}
        with (
            patch.object(handler, "_dynamodb_client") as make_dynamodb,
            patch.object(handler, "_secrets_manager_client") as make_secrets_manager,
        ):
            with self.assertRaisesRegex(ValueError, "db_host"):
                handler.lambda_handler(event, None)

        make_dynamodb.assert_not_called()
        make_secrets_manager.assert_not_called()

    def test_invalid_port_fails_before_creating_clients(self):
        event = {**self.event, "db_port": "not-a-port"}
        with patch.object(handler, "_dynamodb_client") as make_dynamodb:
            with self.assertRaisesRegex(ValueError, "db_port must be an integer"):
                handler.lambda_handler(event, None)
        make_dynamodb.assert_not_called()

    def test_existing_lock_fails_without_fetching_secret_or_releasing_another_runs_lock(self):
        dynamodb = FakeDynamoDB(put_error=ApiError("ConditionalCheckFailedException"))
        secrets_manager = FakeSecretsManager()
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect") as connect,
        ):
            with self.assertRaisesRegex(RuntimeError, "another bootstrap run holds an unexpired lock"):
                handler.lambda_handler(self.event, None)

        self.assertEqual(secrets_manager.calls, [])
        connect.assert_not_called()
        self.assertEqual(dynamodb.deletes, [])

    def test_database_error_releases_lock_and_closes_connection(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager()
        connection = FakeConnection(error=RuntimeError("SQL failed"))
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect", return_value=connection),
        ):
            with self.assertRaisesRegex(RuntimeError, "SQL failed"):
                handler.lambda_handler(self.event, None)

        self.assertEqual(len(dynamodb.deletes), 1)
        self.assertTrue(connection.closed)

    def test_autocommit_setup_failure_closes_connection_and_releases_lock(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager()
        connection = FakeConnection(autocommit_error=RuntimeError("autocommit failed"))
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect", return_value=connection),
        ):
            with self.assertRaisesRegex(RuntimeError, "connecting to Aurora"):
                handler.lambda_handler(self.event, None)

        self.assertTrue(connection.closed)
        self.assertEqual(len(dynamodb.deletes), 1)

    def test_connection_error_does_not_expose_secret(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager()
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(
                handler.pg8000.dbapi,
                "connect",
                side_effect=RuntimeError("connection failed with secret-password"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "connecting to Aurora") as error:
                handler.lambda_handler(self.event, None)

        self.assertNotIn("secret-password", str(error.exception))
        self.assertTrue(error.exception.__suppress_context__)
        self.assertEqual(len(dynamodb.deletes), 1)

    def test_failed_postcondition_releases_lock_and_closes_connection(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager()
        connection = FakeConnection(postcondition_value=False)
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect", return_value=connection),
        ):
            with self.assertRaisesRegex(RuntimeError, "bootstrap post-condition failed"):
                handler.lambda_handler(self.event, None)

        self.assertEqual(len(dynamodb.deletes), 1)
        self.assertTrue(connection.closed)

    def test_malformed_secret_releases_lock_without_opening_database_connection(self):
        dynamodb = FakeDynamoDB()
        secrets_manager = FakeSecretsManager(secret={"username": "master"})
        with (
            patch.object(handler, "_dynamodb_client", return_value=dynamodb),
            patch.object(handler, "_secrets_manager_client", return_value=secrets_manager),
            patch.object(handler.pg8000.dbapi, "connect") as connect,
        ):
            with self.assertRaisesRegex(RuntimeError, "missing username or password"):
                handler.lambda_handler(self.event, None)

        self.assertEqual(len(dynamodb.deletes), 1)
        connect.assert_not_called()

    def test_sql_splitter_preserves_quoted_and_commented_semicolons(self):
        sql = """-- comment ;
        SELECT ';'; /* comment ; /* nested ; */ done */
        DO $body$ BEGIN PERFORM 1; PERFORM 2; END $body$;
        SELECT 3
        """

        statements = handler.split_sql_statements(sql)

        self.assertEqual(len(statements), 3)
        self.assertIn("SELECT ';'", statements[0])
        self.assertIn("PERFORM 1; PERFORM 2;", statements[1])
        self.assertEqual(statements[2], "SELECT 3")

    def test_sql_splitter_rejects_unterminated_dollar_quote(self):
        with self.assertRaisesRegex(ValueError, "unterminated PostgreSQL dollar quote"):
            handler.split_sql_statements("DO $$ BEGIN PERFORM 1;")


if __name__ == "__main__":
    unittest.main()
