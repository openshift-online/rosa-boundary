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
            'id': 'event-1', 'source': 'aws.ecs', 'detail-type': 'ECS Task State Change',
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

    def test_unavailable_metadata_retries(self):
        for response in ({'tasks': []}, {'tasks': [dict(self.task, tags=[])]},
                         {'tasks': [self.task], 'failures': [{'reason': 'MISSING'}]}):
            with self.subTest(response=response):
                self.ecs.describe_tasks.return_value = response
                with self.assertRaises(RuntimeError):
                    self.observe()

    def test_maintenance_task_is_ignored(self):
        self.task['tags'] = [{'key': 'Purpose', 'value': 'maintenance'}]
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
