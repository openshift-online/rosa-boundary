"""Durable host-admission state for EC2 session isolation (ROSAENG-77370).

The host-admission DynamoDB table is the authority for one-investigation-per-host.
Placement is allowed *iff* a conditional write wins the FRESH -> CLAIMED claim;
every ambiguous or unreadable state fails closed (never treated as FRESH). See
docs/architecture/ec2-session-isolation-design.md.

    FRESH --claim(CAS)--> CLAIMED --task observed--> USED --sweep--> RETIRED

This module holds the low-level primitives shared by the fleet controller (which
owns row creation and the USED/RETIRED sweep) and create-investigation (which
performs the claim). The compare-and-set is the authority: a prior read showing
FRESH proves nothing, only a successful conditional write does.
"""

import time
from typing import Any, Dict, List, Optional

from botocore.exceptions import ClientError

FRESH = 'FRESH'
CLAIMED = 'CLAIMED'
USED = 'USED'
RETIRED = 'RETIRED'

# Only FRESH hosts may be placed on. Everything else (including a missing row)
# fails closed.
PLACEABLE_STATES = frozenset({FRESH})


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get('Error', {}).get('Code') == 'ConditionalCheckFailedException'


def register_fresh(
    dynamodb: Any,
    table: str,
    instance_id: str,
    *,
    cluster_id: Optional[str] = None,
    template_version: Optional[int] = None,
) -> bool:
    """Record a newly observed host as FRESH, exactly once.

    The write is conditional on ``attribute_not_exists(ec2_instance_id)`` so
    re-observing the same host is a no-op and can never reset a CLAIMED/USED/
    RETIRED host back to FRESH. Returns True if this call created the row, False
    if a row already existed.
    """
    item: Dict[str, Any] = {
        'ec2_instance_id': {'S': instance_id},
        'state': {'S': FRESH},
    }
    if cluster_id:
        item['cluster_id'] = {'S': cluster_id}
    if template_version is not None:
        item['template_version'] = {'N': str(template_version)}

    try:
        dynamodb.put_item(
            TableName=table,
            Item=item,
            ConditionExpression='attribute_not_exists(ec2_instance_id)',
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def get_host(dynamodb: Any, table: str, instance_id: str) -> Optional[Dict[str, Any]]:
    """Return the raw item for a host, or None when no row exists.

    Uses a strongly consistent read so a row written moments earlier is visible;
    the claim's safety still rests on the conditional write, not this read.
    """
    response = dynamodb.get_item(
        TableName=table,
        Key={'ec2_instance_id': {'S': instance_id}},
        ConsistentRead=True,
    )
    return response.get('Item')


def host_state(item: Optional[Dict[str, Any]]) -> Optional[str]:
    """Return the state of a raw item, or None for a missing/stateless row."""
    if not item:
        return None
    return item.get('state', {}).get('S')


def claimed_at_epoch(item: Optional[Dict[str, Any]]) -> Optional[int]:
    """Return the claimed_at epoch of a raw item, or None when absent."""
    if not item:
        return None
    raw = item.get('claimed_at', {}).get('N')
    return int(raw) if raw is not None else None


def is_placeable(item: Optional[Dict[str, Any]]) -> bool:
    """A host is placeable iff it has a row in a placeable state (FRESH).

    A missing row (``item is None``) is never placeable: a host with no durable
    record is treated as not fresh, fail-closed.
    """
    return host_state(item) in PLACEABLE_STATES


def fresh_instance_ids(dynamodb: Any, table: str) -> List[str]:
    """Return the ids of hosts currently recorded as FRESH.

    This is only a *candidate* list: the claim's conditional write is the
    authority, so a host listed here may already have been claimed by the time
    it is attempted. Callers must treat a failed claim as "try the next", never
    as an error. The table is bounded by pool size, so a filtered Scan is cheap
    and avoids a secondary index (whose eventual consistency would add nothing,
    since the CAS is what actually decides).
    """
    ids: List[str] = []
    kwargs: Dict[str, Any] = {
        'TableName': table,
        'FilterExpression': '#s = :fresh',
        'ExpressionAttributeNames': {'#s': 'state'},
        'ExpressionAttributeValues': {':fresh': {'S': FRESH}},
        'ProjectionExpression': 'ec2_instance_id',
    }
    while True:
        response = dynamodb.scan(**kwargs)
        for item in response.get('Items', []):
            instance_id = item.get('ec2_instance_id', {}).get('S')
            if instance_id:
                ids.append(instance_id)
        last = response.get('LastEvaluatedKey')
        if not last:
            return ids
        kwargs['ExclusiveStartKey'] = last


def find_investigation_host(
    dynamodb: Any, table: str, investigation_id: str
) -> Optional[str]:
    """Return the host already claimed by this investigation, if any.

    Makes the claim idempotent per investigation: a retried create that already
    won a host finds it here and reuses it instead of consuming a second host.
    Matches CLAIMED or USED rows carrying this investigation_id.
    """
    kwargs: Dict[str, Any] = {
        'TableName': table,
        'FilterExpression': 'investigation_id = :inv AND (#s = :claimed OR #s = :used)',
        'ExpressionAttributeNames': {'#s': 'state'},
        'ExpressionAttributeValues': {
            ':inv': {'S': investigation_id},
            ':claimed': {'S': CLAIMED},
            ':used': {'S': USED},
        },
        'ProjectionExpression': 'ec2_instance_id',
    }
    while True:
        response = dynamodb.scan(**kwargs)
        for item in response.get('Items', []):
            instance_id = item.get('ec2_instance_id', {}).get('S')
            if instance_id:
                return instance_id
        last = response.get('LastEvaluatedKey')
        if not last:
            return None
        kwargs['ExclusiveStartKey'] = last


def all_hosts(dynamodb: Any, table: str) -> Dict[str, Dict[str, Any]]:
    """Return every host row keyed by ec2_instance_id.

    One Scan of a pool-sized table gives the controller the whole lifecycle view
    (state + claimed_at) for ready-slot accounting and the retire sweep, instead
    of a read per host. Rows for already-terminated instances may linger until
    TTL; the controller only acts on rows that match a live container instance.
    """
    rows: Dict[str, Dict[str, Any]] = {}
    kwargs: Dict[str, Any] = {
        'TableName': table,
        'ProjectionExpression': 'ec2_instance_id, #s, claimed_at',
        'ExpressionAttributeNames': {'#s': 'state'},
    }
    while True:
        response = dynamodb.scan(**kwargs)
        for item in response.get('Items', []):
            instance_id = item.get('ec2_instance_id', {}).get('S')
            if instance_id:
                rows[instance_id] = item
        last = response.get('LastEvaluatedKey')
        if not last:
            return rows
        kwargs['ExclusiveStartKey'] = last


def observe_task(dynamodb: Any, table: str, instance_id: str) -> bool:
    """Promote a host to USED once the controller observes a task on it.

    Controller-side counterpart to mark_used: it needs no investigation_id, only
    that the host is currently CLAIMED. This backstops create-investigation's
    best-effort confirmation so a host carrying a task cannot linger CLAIMED.
    Returns True if this call made the transition.
    """
    try:
        dynamodb.update_item(
            TableName=table,
            Key={'ec2_instance_id': {'S': instance_id}},
            UpdateExpression='SET #s = :used',
            ConditionExpression='#s = :claimed',
            ExpressionAttributeNames={'#s': 'state'},
            ExpressionAttributeValues={
                ':used': {'S': USED},
                ':claimed': {'S': CLAIMED},
            },
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def claim_host(
    dynamodb: Any,
    table: str,
    instance_id: str,
    investigation_id: str,
    now_epoch: Optional[int] = None,
) -> bool:
    """Attempt the FRESH -> CLAIMED transition for one host, exactly once.

    The conditional write is the authority: it succeeds only if the row exists
    and is still FRESH, so concurrent claims on the same host produce exactly
    one winner. Returns True on a won claim, False when another claim won first
    or the host is no longer FRESH (ConditionalCheckFailed). All other errors
    propagate so the caller can fail closed.
    """
    claimed_at = int(now_epoch if now_epoch is not None else time.time())
    try:
        dynamodb.update_item(
            TableName=table,
            Key={'ec2_instance_id': {'S': instance_id}},
            UpdateExpression='SET #s = :claimed, investigation_id = :inv, claimed_at = :ts',
            ConditionExpression='attribute_exists(ec2_instance_id) AND #s = :fresh',
            ExpressionAttributeNames={'#s': 'state'},
            ExpressionAttributeValues={
                ':claimed': {'S': CLAIMED},
                ':fresh': {'S': FRESH},
                ':inv': {'S': investigation_id},
                ':ts': {'N': str(claimed_at)},
            },
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def mark_used(dynamodb: Any, table: str, instance_id: str, investigation_id: str) -> bool:
    """Confirm a launched host as USED (CLAIMED -> USED).

    Conditional on the host still being CLAIMED by this investigation. A failure
    is not fatal: the controller sweep also promotes a host carrying a task to
    USED, so this is a best-effort confirmation. Returns True if this call made
    the transition.
    """
    try:
        dynamodb.update_item(
            TableName=table,
            Key={'ec2_instance_id': {'S': instance_id}},
            UpdateExpression='SET #s = :used',
            ConditionExpression='#s = :claimed AND investigation_id = :inv',
            ExpressionAttributeNames={'#s': 'state'},
            ExpressionAttributeValues={
                ':used': {'S': USED},
                ':claimed': {'S': CLAIMED},
                ':inv': {'S': investigation_id},
            },
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def retire_host(
    dynamodb: Any,
    table: str,
    instance_id: str,
    *,
    ttl_epoch: Optional[int] = None,
) -> None:
    """Move a host to RETIRED (terminal), unconditionally.

    Retiring is always safe - it can only remove a host from placement, never
    add one - so there is no condition: a claimed-then-abandoned host, an
    ambiguous state, or any post-claim failure resolves here and the host is
    never reused. An optional ttl lets DynamoDB purge the row later; the absence
    of a row is itself fail-closed (not placeable), so purging is safe.
    """
    expression = 'SET #s = :retired'
    values: Dict[str, Any] = {':retired': {'S': RETIRED}}
    if ttl_epoch is not None:
        expression += ', #ttl = :ttl'
        values[':ttl'] = {'N': str(int(ttl_epoch))}
    names = {'#s': 'state'}
    if ttl_epoch is not None:
        names['#ttl'] = 'ttl'
    dynamodb.update_item(
        TableName=table,
        Key={'ec2_instance_id': {'S': instance_id}},
        UpdateExpression=expression,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    )
