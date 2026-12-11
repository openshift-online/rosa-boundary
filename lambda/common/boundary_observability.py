"""Operational telemetry only; never use log delivery as a durable audit write."""

import json
import os
import re
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from functools import cache
from typing import Any

from aws_lambda_powertools import Logger
from aws_lambda_powertools.metrics import EphemeralMetrics, MetricUnit

NAMESPACE = 'ROSABoundary'
_COLD_START = True
_ID_FIELDS = {'cluster_id', 'incident_id', 'investigation_id', 'ecs_cluster',
              'route', 'action', 'function_request_id', 'sqs_message_id'}
_BOOL_FIELDS = {'has_oidc_header', 'has_authorization_header', 'cold_start'}
_IDENTIFIER = re.compile(r'[A-Za-z0-9_./:@-]{1,256}')


def service_name(default: str = 'rosa-boundary') -> str:
    return os.environ.get('POWERTOOLS_SERVICE_NAME') or default


@cache
def _logger(service: str) -> Logger:
    return Logger(service=service, stream=sys.stderr)


def get_logger(default: str = 'rosa-boundary') -> Logger:
    return _logger(service_name(default))


def append_context(logger: Logger, **fields: Any) -> None:
    """Callers must validate provenance; a well-shaped identifier is not necessarily safe."""
    with suppress(Exception):
        safe = {k: v for k, v in fields.items() if
                (k in _ID_FIELDS and isinstance(v, str) and _IDENTIFIER.fullmatch(v)) or
                (k in _BOOL_FIELDS and type(v) is bool) or
                (k == 'batch_size' and type(v) is int and 0 <= v < 2**53)}
        logger.append_keys(**safe)


def bind_invocation(logger: Logger, context: Any = None, **fields: Any) -> None:
    global _COLD_START
    with suppress(Exception):
        logger.clear_state()
        append_context(logger, **fields, cold_start=_COLD_START,
                       function_request_id=getattr(context, 'aws_request_id', None))
    _COLD_START = False


@contextmanager
def scoped(logger: Logger, **fields: Any) -> Iterator[None]:
    """Restore the parent context even when record processing raises or binds more keys."""
    before: dict[str, Any] = {}
    with suppress(Exception):
        before = logger.get_current_keys().copy()
        append_context(logger, **fields)
    try:
        yield
    finally:
        with suppress(Exception):
            logger.clear_state()
            logger.append_keys(**before)


def build_document(dimensions: Mapping[str, Any], metrics: Mapping[str, float],
                   metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
    # At 100 metrics Powertools flushes to stdout before we can attach metadata.
    if len(metrics) >= 100:
        raise ValueError('Too many metrics for a single Boundary observation')
    builder = EphemeralMetrics(namespace=NAMESPACE, service='')
    for name, value in dimensions.items():
        builder.add_dimension(name=name, value=(str(value).strip() if value is not None else '') or 'unknown')
    for name, sample in metrics.items():
        unit = MetricUnit.Seconds if name.endswith('Seconds') else MetricUnit.Count
        builder.add_metric(name=name, value=sample, unit=unit)
    for name, value in (metadata or {}).items():
        if name == '_aws' or name in dimensions or name in metrics:
            raise ValueError('Overlapping EMF property')
        builder.add_metadata(key=name, value=value)
    document = dict(builder.serialize_metric_set())
    # Logs Insights consumers query scalar fields rather than array elements.
    document.update(metrics)
    return document


def emit(dimensions: Mapping[str, Any], metrics: Mapping[str, float],
         metadata: Mapping[str, Any] | None = None, logger: Logger | None = None,
         failure_message: str = 'Telemetry could not be published') -> None:
    try:
        print(json.dumps(build_document(dimensions, metrics, metadata), allow_nan=False), flush=True)
    except Exception:
        with suppress(Exception):
            (logger or get_logger()).warning(failure_message)
