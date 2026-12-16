"""Observe ECS lifecycle events without making task lifecycle decisions."""

from contextlib import suppress
from datetime import datetime
import boundary_observability as observability
import re
from typing import TypedDict
from uuid import UUID


STOP_CODES = {'TaskFailedToStart', 'EssentialContainerExited', 'UserInitiated',
              'ServiceSchedulerInitiated', 'SpotInterruption', 'TerminationNotice'}


class TaskDetail(TypedDict, total=False):
    clusterArn: str
    lastStatus: str
    taskArn: str
    startedBy: str
    stopCode: str
    stoppedAt: str
    startedAt: str
    version: int


TaskEvent = TypedDict('TaskEvent', {
    'detail-type': str, 'detail': TaskDetail, 'source': str, 'id': str, 'time': str,
}, total=False)


def observe(event: TaskEvent, ecs, cluster: str) -> dict[str, int]:
    """Count delivered RUNNING/STOPPED observations, with owner details in logs only.

    EventBridge and Lambda can replay events. These are operational observations,
    not unique-task counts. DescribeTasks supplies ownership tags; event contents
    (including stoppedReason and container errors) are never dumped to logs.
    """
    if event.get('source') != 'aws.ecs':
        return {'observed': 0}
    detail = event.get('detail')
    if not isinstance(detail, dict):
        raise ValueError('Invalid ECS lifecycle detail')
    cluster_arn = detail.get('clusterArn')
    state = detail.get('lastStatus')
    if (not isinstance(cluster_arn, str) or cluster_arn.rsplit('/', 1)[-1] != cluster
            or state not in ('RUNNING', 'STOPPED')):
        return {'observed': 0}
    task_arn = detail.get('taskArn')
    if not isinstance(task_arn, str) or not task_arn:
        raise ValueError('Invalid ECS lifecycle task ARN')
    response = ecs.describe_tasks(cluster=cluster, tasks=[task_arn], include=['TAGS'])
    tasks = response.get('tasks', [])
    if response.get('failures') or len(tasks) != 1 or tasks[0].get('taskArn') != task_arn:
        raise RuntimeError('Lifecycle task metadata unavailable')
    task = tasks[0]
    tags = {tag['key']: tag.get('value', '') for tag in task.get('tags', [])}
    if not (tags.get('investigation_id') and tags.get('oidc_sub')):
        # RunTask sets the investigation's 36-hex startedBy digest at launch.
        # It can identify a pending tag read even when only ECS-managed tags are visible.
        started_by = task.get('startedBy') or detail.get('startedBy') or ''
        if tags.get('BoundaryResource') == 'session' or re.fullmatch(r'[0-9a-f]{36}', started_by):
            raise RuntimeError('Lifecycle task tags unavailable')
        return {'observed': 0}

    stop_code = 'none' if state == 'RUNNING' else detail.get('stopCode')
    if state == 'STOPPED' and (not isinstance(stop_code, str) or stop_code not in STOP_CODES):
        stop_code = 'unknown'
    metrics: dict[str, int | float] = {'TaskLifecycleEvents': 1}
    if state == 'STOPPED':
        try:
            stopped = datetime.fromisoformat(detail['stoppedAt'].replace('Z', '+00:00'))
            # Widen the parsed type for ty 1.3's timezone-specific subtraction overloads.
            started: datetime = datetime.fromisoformat(detail['startedAt'].replace('Z', '+00:00'))
            seconds = (stopped - started).total_seconds()
            if seconds >= 0:
                metrics['TaskRuntimeSeconds'] = seconds
        except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
            pass  # A failed startup has no RUNNING timestamp; do not invent a zero.

    event_log: dict[str, str | int | None] = {
        'event': 'task_lifecycle_observed', 'TaskID': task_arn.rsplit('/', 1)[-1],
        'InvestigationID': tags['investigation_id'],
        'ClusterID': tags.get('cluster_id'),
    }
    event_id, event_time, version = event.get('id'), event.get('time'), detail.get('version')
    if isinstance(event_id, str):
        with suppress(ValueError):
            UUID(event_id)
            event_log['EventID'] = event_id
    if isinstance(event_time, str):
        with suppress(ValueError):
            datetime.fromisoformat(event_time)
            event_log['EventTime'] = event_time
    if type(version) is int:
        event_log['TaskVersion'] = version
    # These describe the task owner, not necessarily the person who stopped it.
    if tags.get('username'):
        event_log['OwnerUsername'] = tags['username']
    try:
        event_log['OwnerUUID'] = str(UUID(tags['uuid']))
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    observability.emit({'ECSCluster': cluster, 'State': state, 'StopCode': stop_code},
                       metrics, event_log)
    return {'observed': 1}
