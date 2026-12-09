"""Observe ECS lifecycle events without making task lifecycle decisions."""

from datetime import datetime
import json
import re
import time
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
    detail = event.get('detail', {})
    cluster_arn = detail.get('clusterArn', '')
    state = detail.get('lastStatus')
    if (event.get('source') != 'aws.ecs' or state not in {'RUNNING', 'STOPPED'}
            or cluster_arn.rsplit('/', 1)[-1] != cluster):
        return {'observed': 0}
    task_arn = detail['taskArn']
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
    if stop_code != 'none' and stop_code not in STOP_CODES:
        stop_code = 'unknown'
    metrics: dict[str, int | float] = {'TaskLifecycleEvents': 1}
    if state == 'STOPPED':
        try:
            seconds = (datetime.fromisoformat(detail['stoppedAt'].replace('Z', '+00:00'))
                       - datetime.fromisoformat(detail['startedAt'].replace('Z', '+00:00'))  # ty: ignore[unsupported-operator]
                       ).total_seconds()
            if seconds >= 0:
                metrics['TaskRuntimeSeconds'] = seconds
        except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
            pass  # A failed startup has no RUNNING timestamp; do not invent a zero.

    event_log = {
        '_aws': {'Timestamp': time.time_ns() // 1_000_000, 'CloudWatchMetrics': [{
            'Namespace': 'ROSABoundary',
            'Dimensions': [['ECSCluster', 'State', 'StopCode']],
            'Metrics': [{'Name': name, 'Unit': 'Seconds' if name.endswith('Seconds') else 'Count'}
                        for name in metrics],
        }]},
        'ECSCluster': cluster, 'State': state, 'StopCode': stop_code, **metrics,
        'event': 'task_lifecycle_observed', 'EventID': event.get('id'),
        'TaskID': task_arn.rsplit('/', 1)[-1], 'TaskVersion': detail.get('version'),
        'EventTime': event.get('time'), 'InvestigationID': tags['investigation_id'],
        'ClusterID': tags.get('cluster_id'),
    }
    # These describe the task owner, not necessarily the person who stopped it.
    if tags.get('username'):
        event_log['OwnerUsername'] = tags['username']
    try:
        event_log['OwnerUUID'] = str(UUID(tags['uuid']))
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    print(json.dumps(event_log), flush=True)
    return {'observed': 1}
