"""Lifecycle observations must never run the mutating reaper path."""

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import unittest
from unittest.mock import Mock, patch

import task_observability as observation


class TestTaskObservability(unittest.TestCase):
    def setUp(self):
        self.event = {
            'id': 'f1f478ee-b486-437b-a252-ffe395d1044c', 'source': 'aws.ecs', 'detail-type': 'ECS Task State Change',
            'time': '2026-12-03T12:00:00Z',
            'detail': {'clusterArn': 'arn:aws:ecs:us-east-1:123:cluster/test-cluster',
                       'taskArn': 'arn:aws:ecs:us-east-1:123:task/test-cluster/task-1',
                       'lastStatus': 'STOPPED', 'version': 8, 'stopCode': 'UserInitiated',
                       'startedAt': '2026-12-03T11:00:00Z',
                       'stoppedAt': '2026-12-03T12:00:00Z',
                       'stoppedReason': 'private error text'},
        }
        self.ecs = Mock()
        self.task = {'taskArn': self.event['detail']['taskArn'], 'tags': [
            {'key': key, 'value': value} for key, value in {
                'investigation_id': 'investigation-1', 'cluster_id': 'cluster-1',
                'oidc_sub': 'private-subject', 'username': 'alice',
                'uuid': '7b5e6e92-0d75-11e7-851d-28d244ea5a6d',
            }.items()
        ]}
        self.ecs.describe_tasks.return_value = {'tasks': [self.task]}

    def observe(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = observation.observe(self.event, self.ecs, 'test-cluster')
        return result, json.loads(output.getvalue()) if output.getvalue() else None

    def test_stop_runtime_owner_and_bounded_dimensions(self):
        result, event = self.observe()
        self.assertEqual(result, {'observed': 1})
        self.assertEqual(event['TaskRuntimeSeconds'], 3600)
        self.assertEqual(event['OwnerUsername'], 'alice')
        self.assertEqual(event['OwnerUUID'], '7b5e6e92-0d75-11e7-851d-28d244ea5a6d')
        self.assertEqual(event['_aws']['CloudWatchMetrics'][0]['Dimensions'],
                         [['ECSCluster', 'State', 'StopCode']])
        self.assertNotIn('private', json.dumps(event))
        self.assertEqual(self.ecs.method_calls[0][0], 'describe_tasks')
        self.assertEqual(len(self.ecs.method_calls), 1)

    def test_replay_counts_each_delivery(self):
        events = [self.observe()[1] for _ in range(2)]
        self.assertEqual([event['EventID'] for event in events], [self.event['id']] * 2)
        self.assertEqual(sum(event['TaskLifecycleEvents'] for event in events), 2)

    def test_running_does_not_claim_runtime_or_stop_reason(self):
        self.event['detail']['lastStatus'] = 'RUNNING'
        _, event = self.observe()
        self.assertNotIn('TaskRuntimeSeconds', event)
        self.assertEqual(event['StopCode'], 'none')

    def test_invalid_runtime_is_omitted_and_stop_reason_is_bounded(self):
        for stamp in (None, 'invalid', '2026-12-03T13:00:00Z', '2026-12-03T11:00:00'):
            with self.subTest(stamp=stamp):
                self.event['detail']['startedAt'] = stamp
                self.event['detail']['stopCode'] = 'attacker-controlled'
                _, event = self.observe()
                self.assertNotIn('TaskRuntimeSeconds', event)
                self.assertEqual(event['StopCode'], 'unknown')

    def test_missing_identity_does_not_substitute_subject_for_uuid(self):
        self.task['tags'] = self.task['tags'][:3]
        _, event = self.observe()
        self.assertNotIn('OwnerUUID', event)
        self.assertNotIn('OwnerUsername', event)

    def test_malformed_optional_fields_are_omitted_independently(self):
        fields = {'EventID': (self.event, 'id'), 'EventTime': (self.event, 'time'),
                  'TaskVersion': (self.event['detail'], 'version')}
        for omitted, (target, key) in fields.items():
            for invalid in ({'secret': 'private'}, 'invalid', True):
                with self.subTest(field=key, invalid=invalid), patch.dict(target, {key: invalid}):
                    result, event = self.observe()
                    self.assertEqual(result, {'observed': 1})
                    self.assertEqual(event['TaskLifecycleEvents'], 1)
                    self.assertNotIn(omitted, event)
                    for name, (source, field) in fields.items():
                        if name != omitted:
                            self.assertEqual(event[name], source[field])

    def test_invalid_task_arn_fails_before_lookup(self):
        self.event['detail']['taskArn'] = {'secret': 'private'}
        with self.assertRaisesRegex(ValueError, '^Invalid ECS lifecycle task ARN'):
            self.observe()
        self.ecs.describe_tasks.assert_not_called()

    def test_unavailable_metadata_retries(self):
        for response in ({'tasks': []}, {'tasks': [dict(self.task, taskArn='other-task')]},
                         {'tasks': [self.task], 'failures': [{'reason': 'MISSING'}]}):
            with self.subTest(response=response):
                self.ecs.describe_tasks.return_value = response
                with self.assertRaises(RuntimeError):
                    self.observe()

    def test_marked_session_retries_until_both_identity_tags_are_visible(self):
        complete_tags = self.task['tags']
        for missing in ('investigation_id', 'oidc_sub'):
            with self.subTest(missing=missing):
                self.task['tags'] = [{'key': 'BoundaryResource', 'value': 'session'}] + [
                    tag for tag in complete_tags if tag['key'] != missing
                ]
                with self.assertRaisesRegex(RuntimeError, 'tags unavailable'):
                    self.observe()
        self.task['tags'] = complete_tags
        result, event = self.observe()
        self.assertEqual(result, {'observed': 1})
        self.assertEqual(event['InvestigationID'], 'investigation-1')

    def test_session_launch_marker_retries_even_before_custom_tags_are_visible(self):
        for source in (self.task, self.event['detail']):
            for tags in ([], [{'key': 'aws:ecs:clusterName', 'value': 'test-cluster'}]):
                with self.subTest(source='task' if source is self.task else 'event', tags=tags):
                    source['startedBy'] = '0123456789abcdef0123456789abcdef0123'
                    self.task['tags'] = tags
                    with self.assertRaisesRegex(RuntimeError, 'tags unavailable'):
                        self.observe()
                    del source['startedBy']

    def test_standalone_and_maintenance_tasks_are_ignored(self):
        for tags, started_by in (([], ''), ([{'key': 'Purpose', 'value': 'maintenance'}], 'maintenance')):
            with self.subTest(started_by=started_by):
                self.task['tags'] = tags
                self.task['startedBy'] = started_by
                self.assertEqual(self.observe(), ({'observed': 0}, None))

    def test_other_sources_clusters_and_states_are_ignored(self):
        original = deepcopy(self.event)
        for path, value in (('source', 'user'), ('clusterArn', 'other-cluster'),
                            ('lastStatus', 'PENDING')):
            self.event = deepcopy(original)
            (self.event if path == 'source' else self.event['detail'])[path] = value
            self.assertEqual(self.observe(), ({'observed': 0}, None))
        self.ecs.describe_tasks.assert_not_called()

    def test_event_dispatch_does_not_list_or_stop_tasks(self):
        with patch('boto3.client'):
            import handler
        with patch.object(handler, 'ecs', self.ecs), patch.object(handler, 'ECS_CLUSTER', 'test-cluster'):
            self.observe()  # First ensure a valid lifecycle fixture.
            with redirect_stdout(io.StringIO()):
                self.assertEqual(handler.lambda_handler(self.event, None), {'observed': 1})
        self.ecs.list_tasks.assert_not_called()
        self.ecs.stop_task.assert_not_called()
