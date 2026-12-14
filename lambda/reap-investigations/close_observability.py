"""Best-effort reaper observations. Never a source of lifecycle decisions."""

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import logging
import time
import uuid

from botocore.exceptions import ClientError

import boundary_close_records as records

logger = logging.getLogger(__name__)
_current: 'ContextVar[Pass | None]' = ContextVar('close_observation', default=None)
FAILURES = {records.STATUS_RETAINED, records.STATUS_CLEANUP_INCOMPLETE}
OUTCOMES = FAILURES | {'accepted', 'waiting_for_tasks', 'verifying', 'completed', 'cancelled', 'unknown'}
PHASES = set('authorize resolve seal sealed drain quiet measuring measure copy verify verified '
             'record error finished intent unknown'.split())
REASONS = set('access_point_missing access_point_replaced access_point_ambiguous identity_conflict '
              'unmanaged_access_point request_superseded manual_seal malformed_seal '
              'filesystem_unmounted workspace_path_invalid workspace_not_directory '
              'record_invalid record_oversized observation_inconclusive source_changed '
              'copy_verification_failed deadline workspace_unsupported late_task service_error '
              'checkpoint_rejected directory_cleanup task_definition_cleanup access_point_cleanup '
              'prepare_delete receipt_record status_record unknown none'.split())


def _label(value, allowed):
    return value if isinstance(value, str) and value in allowed else 'unknown'


def _age(stamp):
    try:
        return max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds()))  # ty: ignore[unsupported-operator]
    except (ValueError, TypeError, OverflowError):
        return None


def _emit(cluster, event, labels, metrics, **properties):
    dimensions = {'ECSCluster': cluster or 'unknown', **labels}
    print(json.dumps({
        '_aws': {'Timestamp': int(time.time() * 1000), 'CloudWatchMetrics': [{
            'Namespace': 'ROSABoundary', 'Dimensions': [list(dimensions)],
            'Metrics': [{'Name': name, 'Unit': 'Seconds' if name.endswith('Seconds') else 'Count'}
                        for name in metrics],
        }]},
        **dimensions, **metrics, 'event': event, **properties,
    }, separators=(',', ':')), flush=True)


def _state(status):
    return (status.get('request_token'), status.get('status'), status.get('phase'),
            status.get('retryable'), status.get('attempt_id'),
            status.get('verification_sha256'), status.get('directory_retained'),
            status.get('access_point_deleted'), status.get('task_definitions_removed'))


class Pass:
    def __init__(self, finalizer, request, existing, recovery):
        self.cluster = finalizer.ecs_cluster
        self.bucket = finalizer.audit_bucket
        self.account = finalizer.account_id
        self.request = request
        self.existing = existing or {}
        self.recovery = bool(recovery)
        self.pass_id = str(uuid.uuid4())
        self.statuses = []
        self.failed_stages = []
        self.stage = None
        self.verified_at = (self.existing.get('updated_at')
                            if self.existing.get('phase') == 'verified' else None)
        self.recovery_failed = False

    def _marker(self):
        # Hash the full request identity; do not give telemetry objects user data.
        identity = [self.request[k] for k in ('cluster_id', 'investigation_id', 'request_token')]
        digest = hashlib.sha256(json.dumps(identity, separators=(',', ':')).encode()).hexdigest()
        args = {'Bucket': self.bucket, 'Key': f'{records.CONTROL_PREFIX}/telemetry/failed/{digest}'}
        if self.account:
            args['ExpectedBucketOwner'] = self.account
        return args

    def _account_failure(self, client, context, status):
        failed = status.get('status') in FAILURES and bool(self.statuses)
        same_request = self.existing.get('request_token') == self.request['request_token']
        if not failed and (not same_request or self.recovery or self._previous_retryable_failure()):
            return {}, False
        # Keep optional network I/O out of the lifecycle's runtime reserve.
        if records.work_seconds(context) < 8:
            return {'InvestigationCloseAccountingGap': 1} if failed else {}, False
        args = self._marker()
        metrics = {}
        prior_failure = False
        try:
            if failed:
                try:
                    # shortcut: no status-history reconciliation; add it if operators need
                    # backfill or crash-consistent counts instead of best-effort telemetry.
                    client.put_object(**args, Body=b'', IfNoneMatch='*', ChecksumAlgorithm='CRC32')
                except ClientError as error:
                    if error.response.get('Error', {}).get('Code') not in ('PreconditionFailed', '412'):
                        raise
                    prior_failure = True
                else:
                    metrics['InvestigationCloseFailedRequests'] = 1
            if prior_failure or not failed:
                key = args.pop('Key')
                markers = client.list_objects_v2(**args, Prefix=key, MaxKeys=1).get('Contents', [])
                marker = next((obj for obj in markers if obj['Key'] == key), None)
                if marker is None:
                    if prior_failure:
                        metrics['InvestigationCloseAccountingGap'] = 1
                    return metrics, prior_failure
                prior_failure = True
                if status.get('retryable') and status.get('status') == records.STATUS_RETAINED:
                    age = _age(marker['LastModified'].isoformat())
                    if age is not None:
                        metrics['InvestigationCloseRetryAgeSeconds'] = age
            elif status.get('retryable') and status.get('status') == records.STATUS_RETAINED:
                metrics['InvestigationCloseRetryAgeSeconds'] = 0
        except Exception:
            metrics['InvestigationCloseAccountingGap'] = 1
        return metrics, prior_failure

    def _previous_retryable_failure(self):
        return (self.existing.get('request_token') == self.request['request_token']
                and self.existing.get('status') == records.STATUS_RETAINED
                and self.existing.get('retryable') is True)

    def flush(self, client, context):
        status, reason = (self.statuses[-1] if self.statuses else
                          (self.existing if self.recovery else {}, 'unknown'))
        metrics, prior_failure = self._account_failure(client, context, status)
        labels = self.labels(status, reason)
        props = self.properties(status)
        if metrics:
            _emit(self.cluster, 'close_request_accounting', labels, metrics, **props)
        previous = self.existing
        previous_reason = None  # The control record does not store a telemetry reason class.
        for record, code in self.statuses:
            if _state(record) != _state(previous) or (previous_reason is not None and code != previous_reason):
                _emit(self.cluster, 'close_status_transition', self.labels(record, code),
                      {'InvestigationCloseStatusTransitions': 1}, **self.properties(record),
                      previous_outcome=_label(previous.get('status'), OUTCOMES))
            previous, previous_reason = record, code
        retry = self.recovery or prior_failure or self._previous_retryable_failure()
        metrics = {'InvestigationClosePasses': 1}
        if retry:
            metrics['InvestigationCloseRetryAttempts'] = 1
        if self.failed_stages:
            metrics['InvestigationClosePassErrors'] = 1
        if self.recovery_failed or (self.statuses and status.get('status') == records.STATUS_CLEANUP_INCOMPLETE):
            metrics['InvestigationCloseRecoveryFailures'] = 1
            age = _age(self.verified_at)
            if age is not None:
                metrics['InvestigationCloseVerifiedCleanupAgeSeconds'] = age
        if self.recovery_failed:
            labels['ReasonClass'] = ('checkpoint_rejected' if self.recovery and
                                     (self.stage or '').startswith('checkpoint_') else
                                     _label(self.failed_stages[-1], REASONS))
        _emit(self.cluster, 'close_pass_finished', labels, metrics, **props,
              failed_stages=self.failed_stages, status_written=bool(self.statuses),
              checkpoint_preserved=self.recovery_failed)

    @staticmethod
    def labels(status, reason):
        return {'Outcome': _label(status.get('status'), OUTCOMES),
                'Phase': _label(status.get('phase'), PHASES),
                'ReasonClass': _label(reason, REASONS),
                'Retryable': {True: 'true', False: 'false'}.get(status.get('retryable'), 'unknown')
                if type(status.get('retryable')) is bool else 'unknown'}

    def properties(self, status):
        attempt = status.get('attempt_id') or (self.existing.get('attempt_id') if self.recovery else None)
        props = {'request_token': self.request['request_token'], 'pass_id': self.pass_id,
                 'attempt_id': attempt or None}
        if status.get('status') in ('completed', 'cleanup_incomplete'):
            props['recorded_disposition'] = {field: status[field] for field, expected in (
                ('directory_retained', bool), ('access_point_deleted', bool),
                ('task_definitions_removed', int)) if type(status.get(field)) is expected}
            if 'task_definition_cleanup' in self.failed_stages:
                props['task_definition_disposition'] = 'partial_or_unknown'
        return props


@contextmanager
def observe_pass(finalizer, client, request, existing, recovery, context):
    observation = Pass(finalizer, request, existing, recovery)
    token = _current.set(observation)
    try:
        yield
    finally:
        _current.reset(token)
        try:
            observation.flush(client, context)
        except Exception:
            logger.warning('Close pass telemetry could not be published')


def persisted(record, reason):
    observation = _current.get()
    if observation is not None:
        observation.statuses.append((record, reason))


def stage(name):
    observation = _current.get()
    if observation is not None:
        observation.stage = name


def failure(name=None, *, preserved_checkpoint=False):
    observation = _current.get()
    if observation is not None:
        name = name or observation.stage or 'unknown'
        if name not in observation.failed_stages:
            observation.failed_stages.append(name)
        observation.recovery_failed |= preserved_checkpoint


def cleanup_reason(default='none', *, include_stage=False):
    observation = _current.get()
    if observation is None:
        return default
    if include_stage and observation.stage in ('receipt_record', 'status_record'):
        failure()
        return observation.stage
    return observation.failed_stages[0] if observation.failed_stages else default


def verified_at(timestamp):
    observation = _current.get()
    if observation is not None and timestamp is not None:
        observation.verified_at = timestamp


def intent_cancelled(cluster):
    try:
        _emit(cluster, 'close_intent_cancelled', Pass.labels(
            {'status': 'cancelled', 'phase': 'intent', 'retryable': False}, 'request_superseded'),
            {'InvestigationCloseIntentCancellations': 1})
    except Exception:
        logger.warning('Close intent telemetry could not be published')
