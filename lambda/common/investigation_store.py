"""Investigation EFS access point operations and close checks.

Entrypoints authenticate their own callers and supply creator tags. This
module checks investigation state, not who may start a session or close it.
EFS and S3 checks are separate observations, not a lock across services.
"""

import hashlib
import json
import os
import re
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

import boundary_observability as observability

logger = observability.get_logger()
CONTROL_PREFIX = '_boundary-close'
TAG_SEAL = 'AuditCloseSeal'
TAG_MANAGED = 'AuditCloseManagedBy'
TAG_REQUEST = 'AuditCloseRequest'
MANAGED_BY = 'rosa-boundary-reaper'
MANAGED_BY_LAMBDA = 'rosa-boundary-lambda'
IDENTIFIER_PATTERN = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]*$')


class HandoverFailedError(Exception):
    """Raised when investigation access point or task admission fails."""

    def __init__(self, message: str, failed_tasks: list | None = None, status_code: int = 500,
                 existing_session_id: Optional[str] = None):
        super().__init__(message)
        self.failed_tasks = failed_tasks or []
        self.status_code = status_code
        self.existing_session_id = existing_session_id


def investigation_admission_block(tags, now=None):
    """Read close and expiry reasons from the investigation's access point tags."""
    if TAG_SEAL in tags:
        if tags.get(TAG_MANAGED) == MANAGED_BY:
            return 'Investigation is closing: an automated close is in progress for audit finalization'
        return 'Investigation sealed for audit verification; contact the operator'
    if TAG_REQUEST in tags:
        return 'Investigation is closing: close request recorded'
    created = tags.get('CreatedAt')
    if not created:
        # Without a creation time we cannot verify the investigation's expiry.
        return ('Legacy investigation is retiring; start a new investigation ID'
                if tags.get('ManagedBy') == MANAGED_BY_LAMBDA else None)
    try:
        instant = datetime.fromisoformat(created.replace('Z', '+00:00'))
        if instant.tzinfo is None:
            raise ValueError('missing offset')
        lifetime = timedelta(hours=float(os.environ.get('INVESTIGATION_EXPIRY_HOURS', '168')))
        if (now or datetime.now(timezone.utc)) >= instant + lifetime:
            return 'Investigation has expired; start a new investigation ID'
    except (AttributeError, ValueError, OverflowError):
        return 'Cannot verify investigation expiry; admission refused'
    return None


def safe_segment(value: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_PATTERN.match(value) or '/' in value:
        raise ValueError('unsafe key segment')
    return value


def requests_prefix(cluster_id: str, investigation_id: str) -> str:
    return (f'{CONTROL_PREFIX}/requests/{safe_segment(cluster_id)}/'
            f'{safe_segment(investigation_id)}/')


def status_key(cluster_id: str, investigation_id: str) -> str:
    return (f'{CONTROL_PREFIX}/status/{safe_segment(cluster_id)}/'
            f'{safe_segment(investigation_id)}.json')


def require_durable_admission(client, cluster_id: str, investigation_id: str) -> None:
    """Any request or status retires the ID, including after AP deletion.

    A request prefix ends in '/'; an exact status key sorts before longer
    keys sharing its prefix. One list result suffices regardless of history.
    Intents alone are not requests. This observation is not a cross-service lock.
    """
    bucket = os.environ.get('S3_AUDIT_BUCKET')
    owner = os.environ.get('AWS_ACCOUNT_ID')
    if not bucket or not owner:
        raise HandoverFailedError('Close admission is not configured', status_code=503)
    requests = requests_prefix(cluster_id, investigation_id)
    status = status_key(cluster_id, investigation_id)
    try:
        for prefix in (requests, status):
            page = client.list_objects_v2(Bucket=bucket, Prefix=prefix, MaxKeys=1,
                                          ExpectedBucketOwner=owner)
            keys = [item['Key'] for item in page.get('Contents', [])]
            if page['KeyCount'] != len(keys) or (not keys and page['IsTruncated']):
                raise ValueError('incomplete admission listing')
            if keys and (prefix == requests or keys[0] == status):
                raise HandoverFailedError(
                    'Investigation has a durable close record; start a new investigation ID',
                    status_code=409)
    except (ClientError, BotoCoreError, KeyError, ValueError) as error:
        response = error.response if isinstance(error, ClientError) else {}
        with suppress(Exception):
            code = response.get('Error', {}).get('Code', '-')
            request_id = response.get('ResponseMetadata', {}).get('RequestId', '-')
            logger.warning(
                'Durable admission lookup failed: lookup=%s exception=%s code=%s request_id=%s',
                'requests' if prefix == requests else 'status', type(error).__name__,
                code if re.fullmatch(r'[A-Za-z0-9._-]{1,64}', code) else '-',
                request_id if re.fullmatch(r'[A-Za-z0-9-]{1,128}', request_id) else '-')
        raise HandoverFailedError('Cannot verify durable close state', status_code=503) from error


def find_existing_access_point(efs, efs_filesystem_id: str, cluster_id: str, investigation_id: str,
                               expected_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Find one usable EFS access point; a stale miss cannot override a known ID."""
    expected_path = f"/{cluster_id}/{investigation_id}"
    paginator = efs.get_paginator('describe_access_points')
    for attempt in range(6):
        match = None
        for page in paginator.paginate(FileSystemId=efs_filesystem_id):
            for ap in page.get('AccessPoints', []):
                tags = {t['Key']: t['Value'] for t in ap.get('Tags', [])}
                path_matches = ap.get('RootDirectory', {}).get('Path') == expected_path
                tags_match = (tags.get('ClusterID') == cluster_id and
                              tags.get('InvestigationID') == investigation_id)
                if path_matches:
                    reason = investigation_admission_block(tags)
                    if reason:
                        raise HandoverFailedError(reason, status_code=409)
                # Neither tags nor the path alone prove this AP belongs to the investigation.
                if path_matches != tags_match:
                    raise HandoverFailedError('Access point tags and root path disagree; contact the operator',
                                              status_code=409)
                if not path_matches:
                    continue
                if match is not None:
                    raise HandoverFailedError('Multiple access points match the investigation; contact the operator',
                                              status_code=409)
                match = ap

        if match is not None:
            if expected_id is not None and match['AccessPointId'] != expected_id:
                raise HandoverFailedError('Investigation access point changed; retry', status_code=409)
            expected_id = match['AccessPointId']
            if match['LifeCycleState'] == 'available':
                return match
            if match['LifeCycleState'] != 'creating':
                raise HandoverFailedError('Investigation access point is not usable', status_code=409)
        elif expected_id is None:
            return None
        if attempt < 5:
            time.sleep(1)
    raise HandoverFailedError('Investigation access point is not ready; retry', status_code=503)


def _dispatch_seed_context(cluster_id: str, investigation_id: str, access_point_id: str) -> None:
    """Queue optional context collection without retrying or blocking admission on failure."""
    function_name = os.environ.get('SEED_CONTEXT_FUNCTION_NAME')
    if not function_name:
        return
    try:
        client = boto3.client('lambda', config=Config(
            connect_timeout=1, read_timeout=1, retries={'total_max_attempts': 1}))
        client.invoke(
            FunctionName=function_name,
            InvocationType='Event',
            Payload=json.dumps({
                'cluster_id': cluster_id,
                'investigation_id': investigation_id,
                'access_point_id': access_point_id,
            }).encode(),
        )
    except Exception:
        with suppress(Exception):
            logger.warning('Failed to dispatch investigation context seeding')


def create_investigation_access_point(efs, efs_filesystem_id, cluster_id, investigation_id, provenance,
                                      on_created=None, *, seed_context=True):
    """Use the same EFS client token from both entrypoints, then verify the result.

    The token is not a cross-entrypoint lock. Do not delete the AP on failure:
    another caller or the close finalizer may already be using it. An optional
    best-effort observer runs after successful creation, before readiness checks.
    """
    key = json.dumps([efs_filesystem_id, cluster_id, investigation_id], separators=(',', ':'))
    created_at = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    try:
        ap_response = efs.create_access_point(
            FileSystemId=efs_filesystem_id,
            ClientToken=hashlib.sha256(key.encode()).hexdigest(),
            PosixUser={
                'Uid': 1000,  # sre user
                'Gid': 1000
            },
            RootDirectory={
                'Path': f"/{cluster_id}/{investigation_id}",
                'CreationInfo': {
                    'OwnerUid': 1000,
                    'OwnerGid': 1000,
                    'Permissions': '0755'
                }
            },
            Tags=[
                {'Key': 'Name', 'Value': f"{cluster_id}-{investigation_id}"},
                {'Key': 'BoundaryResource', 'Value': 'investigation'},
                {'Key': 'ClusterID', 'Value': cluster_id},
                {'Key': 'InvestigationID', 'Value': investigation_id},
                *({'Key': key, 'Value': value} for key, value in provenance.items()),
                {'Key': 'ManagedBy', 'Value': MANAGED_BY_LAMBDA},
                {'Key': 'CreatedAt', 'Value': created_at}
            ]
        )
        expected_id = ap_response['AccessPointId']
        if on_created is not None:
            try:
                on_created(ap_response)
            except Exception:
                with suppress(Exception):
                    logger.warning('Failed to emit investigation-creation metric')
    except ClientError as error:
        if error.response['Error']['Code'] != 'AccessPointAlreadyExists':
            raise
        # EFS identifies the winner by token even if username/CreatedAt differ.
        expected_id = error.response.get('AccessPointId')
        if not expected_id:
            raise HandoverFailedError('Investigation access point creation in progress; retry', status_code=503) from error

        seed_context = False

    # Wait for availability before dispatch. EFS may return another creator's
    # AP for the same token; preserve the winner's seeding decision.
    point = find_existing_access_point(efs, efs_filesystem_id, cluster_id, investigation_id, expected_id)
    if seed_context and point and {'Key': 'CreatedAt', 'Value': created_at} in point.get('Tags', []):
        _dispatch_seed_context(cluster_id, investigation_id, expected_id)
    return point
