"""
Unit tests for the ECS-on-EC2 session pool fleet controller.

These exercise the controller's decision logic against mocked AWS clients.
They prove what the controller does with the answers AWS gives it; they do
not prove ASG scaling, AMI rotation or S3 Files mount behaviour on real
infrastructure, which needs live verification.
"""

import json
import os
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

os.environ['ECS_CLUSTER'] = 'test-cluster'
os.environ['CANARY_CLUSTER'] = 'test-canary'
os.environ['ASG_NAME'] = 'test-asg'
os.environ['LAUNCH_TEMPLATE_ID'] = 'lt-0123456789abcdef0'
os.environ['SSM_AMI_PARAMETER'] = '/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id'
os.environ['EXPECTED_ARCHITECTURE'] = 'x86_64'
os.environ['CANARY_IMAGE'] = 'public.ecr.aws/amazonlinux/amazonlinux:2023'
os.environ['CANARY_FILE_SYSTEM_ID'] = 'fs-canary'
os.environ['CANARY_FILE_SYSTEM_ARN'] = 'arn:aws:s3files:us-east-1:123456789012:file-system/fs-canary'
os.environ['CANARY_FIXTURE_SHA256'] = 'a' * 64
os.environ['CANARY_SUBNET_IDS'] = 'subnet-aaa,subnet-bbb'
os.environ['CANARY_TASK_SG'] = 'sg-canary'
os.environ['POOL_NODE_SG'] = 'sg-node'
os.environ['CANARY_NAME'] = 'test-canary'

# Mock client construction before import: unit tests must not resolve
# workstation AWS regions/credentials or contact AWS.
with patch('boto3.client'):
    import handler


class FleetControllerTestCase(unittest.TestCase):
    """Shared mocked AWS clients."""

    def setUp(self):
        self.mock_ec2 = MagicMock()
        self.mock_ecs = MagicMock()
        self.mock_ssm = MagicMock()
        self.mock_asg = MagicMock()

        self.patchers = [
            patch('handler.ec2', self.mock_ec2),
            patch('handler.ecs', self.mock_ecs),
            patch('handler.ssm', self.mock_ssm),
            patch('handler.autoscaling', self.mock_asg),
        ]
        for patcher in self.patchers:
            patcher.start()

        # Realistic empty shapes. A bare MagicMock would make `.get(...)`
        # return a MagicMock and mask real iteration/int-conversion bugs.
        self.mock_ec2.describe_instances.return_value = {'Reservations': []}
        self.mock_asg.describe_auto_scaling_instances.return_value = {'AutoScalingInstances': []}
        self.mock_asg.describe_auto_scaling_groups.return_value = {'AutoScalingGroups': [{
            'DesiredCapacity': 1, 'MaxSize': 4, 'Instances': [
                {'LifecycleState': 'InService'},
            ],
        }]}
        self.mock_asg.describe_lifecycle_hooks.return_value = {'LifecycleHooks': []}
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': []},
        ]

    def tearDown(self):
        for patcher in self.patchers:
            patcher.stop()


class TestAmiValidation(FleetControllerTestCase):
    """An AMI is only promotable when AWS says it is what we expect."""

    def _image(self, **overrides):
        image = {
            'ImageId': 'ami-good',
            'State': 'available',
            'Architecture': 'x86_64',
            'ImageOwnerAlias': 'amazon',
        }
        image.update(overrides)
        return image

    def test_accepts_available_amazon_x86_64_image(self):
        self.mock_ec2.describe_images.return_value = {'Images': [self._image()]}
        self.assertEqual(handler.validate_ami('ami-good')['ImageId'], 'ami-good')

    def test_rejects_unavailable_image(self):
        self.mock_ec2.describe_images.return_value = {'Images': [self._image(State='pending')]}
        with self.assertRaises(ValueError):
            handler.validate_ami('ami-good')

    def test_rejects_wrong_architecture(self):
        self.mock_ec2.describe_images.return_value = {'Images': [self._image(Architecture='arm64')]}
        with self.assertRaises(ValueError):
            handler.validate_ami('ami-good')

    def test_rejects_non_amazon_publisher(self):
        self.mock_ec2.describe_images.return_value = {'Images': [self._image(ImageOwnerAlias='self')]}
        with self.assertRaises(ValueError):
            handler.validate_ami('ami-good')

    def test_rejects_ambiguous_lookup(self):
        self.mock_ec2.describe_images.return_value = {'Images': [self._image(), self._image()]}
        with self.assertRaises(ValueError):
            handler.validate_ami('ami-good')

    def test_rejects_non_ami_parameter_value(self):
        self.mock_ssm.get_parameter.return_value = {'Parameter': {'Value': 'not-an-ami'}}
        with self.assertRaises(ValueError):
            handler.resolve_recommended_ami()


class TestPromotionGating(FleetControllerTestCase):
    """Nothing is promoted that has not passed a canary."""

    def setUp(self):
        super().setUp()
        self.mock_ec2.describe_launch_template_versions.return_value = {
            'LaunchTemplateVersions': [{
                'VersionNumber': 4,
                'LaunchTemplateData': {'ImageId': 'ami-current'},
            }],
        }
        self.mock_ssm.get_parameter.return_value = {'Parameter': {'Value': 'ami-new'}}
        self.mock_ec2.describe_images.return_value = {'Images': [{
            'ImageId': 'ami-new', 'State': 'available',
            'Architecture': 'x86_64', 'ImageOwnerAlias': 'amazon',
        }]}
        self.mock_ec2.create_launch_template_version.return_value = {
            'LaunchTemplateVersion': {'VersionNumber': 5},
        }
        self.mock_ec2.describe_instances.return_value = {'Reservations': []}
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': []},
        ]

    def test_unchanged_ami_does_not_create_or_promote_a_version(self):
        self.mock_ssm.get_parameter.return_value = {'Parameter': {'Value': 'ami-current'}}
        with patch('handler.run_candidate_canary') as run_canary:
            result = handler.reconcile()
        run_canary.assert_not_called()
        self.mock_ec2.create_launch_template_version.assert_not_called()
        self.mock_ec2.modify_launch_template.assert_not_called()
        self.assertFalse(result['promoted'])

    def test_passing_candidate_is_promoted(self):
        with patch('handler.find_candidate_version', return_value=None), \
             patch('handler.run_candidate_canary',
                   return_value={'passed': True, 'stage': 'none', 'attempts': 1}):
            result = handler.reconcile()
        self.mock_ec2.modify_launch_template.assert_called_once_with(
            LaunchTemplateId='lt-0123456789abcdef0', DefaultVersion='5')
        self.assertTrue(result['promoted'])

    def test_failing_candidate_is_not_promoted(self):
        with patch('handler.find_candidate_version', return_value=None), \
             patch('handler.run_candidate_canary',
                   return_value={'passed': False, 'stage': handler.STAGE_FIXTURE_MISMATCH,
                                 'attempts': 3}):
            result = handler.reconcile()
        self.mock_ec2.modify_launch_template.assert_not_called()
        self.assertTrue(result['promotion_blocked'])

    def test_timed_out_candidate_is_not_promoted(self):
        with patch('handler.find_candidate_version', return_value=None), \
             patch('handler.run_candidate_canary',
                   return_value={'passed': False, 'stage': handler.STAGE_TIMEOUT, 'attempts': 1}):
            result = handler.reconcile()
        self.mock_ec2.modify_launch_template.assert_not_called()
        self.assertTrue(result['promotion_blocked'])

    def test_invalid_candidate_never_reaches_the_canary(self):
        self.mock_ec2.describe_images.return_value = {'Images': [{
            'ImageId': 'ami-new', 'State': 'available',
            'Architecture': 'arm64', 'ImageOwnerAlias': 'amazon',
        }]}
        with patch('handler.run_candidate_canary') as run_canary:
            result = handler.reconcile()
        run_canary.assert_not_called()
        self.mock_ec2.modify_launch_template.assert_not_called()
        self.assertTrue(result['promotion_blocked'])

    def test_candidate_version_is_reused_rather_than_duplicated(self):
        self.mock_ec2.get_paginator.return_value.paginate.return_value = [{
            'LaunchTemplateVersions': [
                {'VersionNumber': 5, 'LaunchTemplateData': {'ImageId': 'ami-new'}},
            ],
        }]
        with patch('handler.run_candidate_canary',
                   return_value={'passed': True, 'stage': 'none', 'attempts': 1}):
            handler.reconcile()
        self.mock_ec2.create_launch_template_version.assert_not_called()
        self.mock_ec2.modify_launch_template.assert_called_once_with(
            LaunchTemplateId='lt-0123456789abcdef0', DefaultVersion='5')

    def test_unreadable_ami_state_blocks_promotion(self):
        self.mock_ssm.get_parameter.side_effect = ClientError(
            {'Error': {'Code': 'AccessDenied'}}, 'GetParameter')
        result = handler.reconcile()
        self.mock_ec2.modify_launch_template.assert_not_called()
        self.assertTrue(result['promotion_blocked'])


class TestCanaryTerminalResult(FleetControllerTestCase):
    """Every run publishes exactly one terminal result, however it ends."""

    def test_image_resolution_failure_still_reports(self):
        with patch('handler.resolve_image_digest',
                   side_effect=handler.CanaryError(handler.STAGE_IMAGE_RESOLUTION, 'boom')), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('baseline', 4)

        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], handler.STAGE_IMAGE_RESOLUTION)
        emit.assert_called_once()
        metrics, dimensions, context = emit.call_args[0]
        self.assertEqual(metrics['CanaryFailure'], 1)
        self.assertEqual(metrics['CanaryCompleted'], 1)
        self.assertEqual(context['FailureStage'], handler.STAGE_IMAGE_RESOLUTION)

    def test_host_launch_failure_still_reports(self):
        with patch('handler.resolve_image_digest', return_value='registry/repo@sha256:abc'), \
             patch('handler.launch_canary_host',
                   side_effect=handler.CanaryError(handler.STAGE_HOST_LAUNCH, 'no capacity')), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('candidate', 7)

        self.assertFalse(result['passed'])
        emit.assert_called_once()
        metrics, dimensions, _ = emit.call_args[0]
        self.assertEqual(metrics['CanaryFailure'], 1)
        self.assertEqual(dimensions['RunType'], 'candidate')

    def test_metric_dimensions_stay_low_cardinality(self):
        # Run IDs, AMI ids, digests and instance ids must never become
        # dimensions; each distinct value would create a new metric.
        with patch('handler.resolve_image_digest',
                   side_effect=handler.CanaryError(handler.STAGE_IMAGE_RESOLUTION, 'boom')), \
             patch('handler.emit_metrics') as emit:
            handler.run_canary('baseline', 4)

        _, dimensions, context = emit.call_args[0]
        self.assertEqual(set(dimensions), {'Environment', 'Region', 'RunType'})
        self.assertIn('RunID', context)

    def test_cleanup_failure_downgrades_a_pass(self):
        with patch('handler.resolve_image_digest', return_value='registry/repo@sha256:abc'), \
             patch('handler.launch_canary_host', return_value='i-1'), \
             patch('handler.wait_for_container_instance', return_value='arn/ci/i-1'), \
             patch('handler.register_canary_task_definition', return_value='td:1'), \
             patch('handler.run_canary_task', return_value='task:1'), \
             patch('handler.await_canary_result', return_value=None), \
             patch('handler.teardown_canary', return_value=False), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('baseline', 4)

        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], handler.STAGE_CLEANUP)
        metrics, _, _ = emit.call_args[0]
        self.assertEqual(metrics['CanaryFailure'], 1)

    def test_successful_run_reports_a_pass(self):
        with patch('handler.resolve_image_digest', return_value='registry/repo@sha256:abc'), \
             patch('handler.launch_canary_host', return_value='i-1'), \
             patch('handler.wait_for_container_instance', return_value='arn/ci/i-1'), \
             patch('handler.register_canary_task_definition', return_value='td:1'), \
             patch('handler.run_canary_task', return_value='task:1'), \
             patch('handler.await_canary_result', return_value=None), \
             patch('handler.teardown_canary', return_value=True), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('baseline', 4)

        self.assertTrue(result['passed'])
        metrics, _, context = emit.call_args[0]
        self.assertEqual(metrics['CanaryFailure'], 0)
        self.assertIn('CanaryMountReadSeconds', metrics)
        self.assertTrue(context['MountReadTimingIsCombined'])

    def test_teardown_runs_even_when_the_task_never_started(self):
        with patch('handler.resolve_image_digest', return_value='registry/repo@sha256:abc'), \
             patch('handler.launch_canary_host', return_value='i-9'), \
             patch('handler.wait_for_container_instance',
                   side_effect=handler.CanaryError(handler.STAGE_HOST_LAUNCH, 'never registered')), \
             patch('handler.teardown_canary', return_value=True) as teardown, \
             patch('handler.emit_metrics'):
            handler.run_canary('baseline', 4)

        teardown.assert_called_once_with('i-9', None, None)


class TestCanaryPlacement(FleetControllerTestCase):
    """A canary must land on the host under test, with no fallback."""

    def test_unplaced_task_is_a_failure(self):
        self.mock_ecs.run_task.return_value = {
            'tasks': [], 'failures': [{'reason': 'RESOURCE:MEMORY'}]}
        with self.assertRaises(handler.CanaryError) as raised:
            handler.run_canary_task('td:1', 'arn/ci/i-1', 'run-1')
        self.assertEqual(raised.exception.stage, handler.STAGE_TASK_START)

    def test_task_is_pinned_to_the_expected_instance(self):
        self.mock_ecs.run_task.return_value = {'tasks': [{'taskArn': 'task:1'}], 'failures': []}
        handler.run_canary_task('td:1', 'i-abc', 'run-1')
        kwargs = self.mock_ecs.run_task.call_args[1]
        self.assertEqual(
            kwargs['placementConstraints'],
            [{'type': 'memberOf', 'expression': 'ec2InstanceId == i-abc'}])
        self.assertEqual(kwargs['launchType'], 'EC2')
        self.assertNotIn('platformVersion', kwargs)
        self.assertEqual(
            kwargs['networkConfiguration']['awsvpcConfiguration']['assignPublicIp'], 'DISABLED')

    def test_placement_uses_the_ec2_id_not_the_container_instance_uuid(self):
        # Regression: the last segment of a containerInstanceArn is a UUID.
        # `ec2InstanceId == <uuid>` matches nothing, so every canary would
        # fail at task_start.
        arn = 'arn:aws:ecs:us-east-1:123456789012:container-instance/c/1f73d099-ab12-4c3d-9e8f-000000000000'
        self.mock_ecs.list_container_instances.return_value = {'containerInstanceArns': [arn]}
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': arn, 'ec2InstanceId': 'i-0abcdef1234567890',
        }]}
        self.mock_ecs.run_task.return_value = {'tasks': [{'taskArn': 'task:1'}], 'failures': []}

        with patch('handler.resolve_image_digest', return_value='registry/repo@sha256:abc'), \
             patch('handler.launch_canary_host', return_value='i-0abcdef1234567890'), \
             patch('handler.register_canary_task_definition', return_value='td:1'), \
             patch('handler.await_canary_result', return_value=None), \
             patch('handler.teardown_canary', return_value=True), \
             patch('handler.emit_metrics'):
            handler.run_canary('baseline', 4)

        expression = self.mock_ecs.run_task.call_args[1]['placementConstraints'][0]['expression']
        self.assertEqual(expression, 'ec2InstanceId == i-0abcdef1234567890')
        self.assertNotIn('1f73d099', expression)

    def test_stopped_without_exit_code_is_not_a_pass(self):
        self.mock_ecs.describe_tasks.return_value = {'tasks': [{
            'lastStatus': 'STOPPED', 'containers': [{}], 'stoppedReason': 'unknown'}]}
        with self.assertRaises(handler.CanaryError) as raised:
            handler.await_canary_result('task:1', handler.time.time() + 30)
        self.assertEqual(raised.exception.stage, handler.STAGE_MOUNT_READ)

    def test_nonzero_exit_is_a_fixture_mismatch(self):
        self.mock_ecs.describe_tasks.return_value = {'tasks': [{
            'lastStatus': 'STOPPED', 'containers': [{'exitCode': 1}], 'stoppedReason': 'check failed'}]}
        with self.assertRaises(handler.CanaryError) as raised:
            handler.await_canary_result('task:1', handler.time.time() + 30)
        self.assertEqual(raised.exception.stage, handler.STAGE_FIXTURE_MISMATCH)

    def test_zero_exit_is_a_pass(self):
        self.mock_ecs.describe_tasks.return_value = {'tasks': [{
            'lastStatus': 'STOPPED', 'containers': [{'exitCode': 0}]}]}
        self.assertIsNone(handler.await_canary_result('task:1', handler.time.time() + 30))

    def test_vanished_task_is_not_a_pass(self):
        self.mock_ecs.describe_tasks.return_value = {'tasks': []}
        with self.assertRaises(handler.CanaryError):
            handler.await_canary_result('task:1', handler.time.time() + 30)

    def test_canary_mounts_read_only_through_a_native_s3files_volume(self):
        self.mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'td:1'}}
        handler.register_canary_task_definition('run-1', 'registry/repo@sha256:abc')
        kwargs = self.mock_ecs.register_task_definition.call_args[1]

        self.assertEqual(kwargs['volumes'][0]['s3filesVolumeConfiguration']['fileSystemArn'], 'arn:aws:s3files:us-east-1:123456789012:file-system/fs-canary')
        container = kwargs['containerDefinitions'][0]
        self.assertTrue(container['mountPoints'][0]['readOnly'])
        self.assertEqual(container['image'], 'registry/repo@sha256:abc')
        self.assertEqual(kwargs['requiresCompatibilities'], ['EC2'])
        self.assertEqual(kwargs['runtimePlatform']['cpuArchitecture'], 'X86_64')


class TestRetirement(FleetControllerTestCase):
    """A host is retired only once its task has stopped."""

    def _fresh(self, running=0, pending=0, status='DRAINING'):
        """retire_instance re-reads state after draining; this is that read."""
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1', 'status': status,
            'runningTasksCount': running, 'pendingTasksCount': pending,
        }]}

    def test_busy_host_is_drained_but_not_terminated(self):
        instance = {
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'ACTIVE', 'runningTasksCount': 1, 'pendingTasksCount': 0,
        }
        self._fresh(running=1)
        self.assertFalse(handler.retire_instance(instance))
        self.mock_ecs.update_container_instances_state.assert_called_once()
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_not_called()
        self.mock_ecs.stop_task.assert_not_called()

    def test_pending_task_also_blocks_termination(self):
        instance = {
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': 0, 'pendingTasksCount': 1,
        }
        self._fresh(pending=1)
        self.assertFalse(handler.retire_instance(instance))
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_not_called()

    def test_idle_drained_host_is_unprotected_then_terminated(self):
        instance = {
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': 0, 'pendingTasksCount': 0,
        }
        self._fresh()
        self.assertTrue(handler.retire_instance(instance))
        self.mock_asg.set_instance_protection.assert_called_once()
        self.assertFalse(
            self.mock_asg.set_instance_protection.call_args[1]['ProtectedFromScaleIn'])
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_called_once()

    def test_failed_drain_does_not_terminate(self):
        self.mock_ecs.update_container_instances_state.side_effect = ClientError(
            {'Error': {'Code': 'InvalidParameterException'}}, 'UpdateContainerInstancesState')
        instance = {
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'ACTIVE', 'runningTasksCount': 0, 'pendingTasksCount': 0,
        }
        self.assertFalse(handler.retire_instance(instance))
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_not_called()


class TestLifecycleBackstop(FleetControllerTestCase):
    """A termination hook waits rather than guessing."""

    def _event(self):
        return {
            'source': 'aws.autoscaling',
            'detail': {
                'EC2InstanceId': 'i-1',
                'LifecycleHookName': 'hook',
                'LifecycleActionToken': 'token',
            },
        }

    def _pool(self, running):
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': ['arn/ci/1']}]
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': running, 'pendingTasksCount': 0,
        }]}

    def test_busy_host_heartbeats_instead_of_completing(self):
        self._pool(running=1)
        result = handler.lambda_handler(self._event(), None)
        self.mock_asg.record_lifecycle_action_heartbeat.assert_called_once()
        self.mock_asg.complete_lifecycle_action.assert_not_called()
        self.assertFalse(result['completed'])

    def test_idle_host_completes_the_action(self):
        self._pool(running=0)
        result = handler.lambda_handler(self._event(), None)
        self.mock_asg.complete_lifecycle_action.assert_called_once()
        self.assertEqual(
            self.mock_asg.complete_lifecycle_action.call_args[1]['LifecycleActionResult'],
            'CONTINUE')
        self.assertTrue(result['completed'])

    def test_incomplete_event_is_ignored(self):
        result = handler.lambda_handler(
            {'source': 'aws.autoscaling', 'detail': {}}, None)
        self.assertFalse(result['handled'])
        self.mock_asg.complete_lifecycle_action.assert_not_called()


class TestReadySlots(FleetControllerTestCase):
    """ReadySlots counts only hosts that could actually take work."""

    def test_counts_only_idle_connected_active_hosts(self):
        instances = [
            {'status': 'ACTIVE', 'agentConnected': True, 'runningTasksCount': 0, 'pendingTasksCount': 0},
            {'status': 'ACTIVE', 'agentConnected': True, 'runningTasksCount': 1, 'pendingTasksCount': 0},
            {'status': 'DRAINING', 'agentConnected': True, 'runningTasksCount': 0, 'pendingTasksCount': 0},
            {'status': 'ACTIVE', 'agentConnected': False, 'runningTasksCount': 0, 'pendingTasksCount': 0},
            {'status': 'ACTIVE', 'agentConnected': True, 'runningTasksCount': 0, 'pendingTasksCount': 1},
        ]
        self.assertEqual(handler.ready_slot_count(instances), 1)


class TestDispatch(FleetControllerTestCase):
    """The handler only does what it was asked to do."""

    def test_unknown_action_is_rejected(self):
        self.assertIn('error', handler.lambda_handler({'action': 'destroy'}, None))

    def test_candidate_canary_is_not_accepted_from_a_schedule(self):
        # Promotion decisions belong to reconcile; a free-floating candidate
        # result would be produced with nothing acting on it.
        result = handler.lambda_handler({'action': 'canary', 'run_type': 'candidate'}, None)
        self.assertIn('error', result)

    def test_baseline_canary_runs_against_the_promoted_version(self):
        self.mock_ec2.describe_launch_template_versions.return_value = {
            'LaunchTemplateVersions': [{
                'VersionNumber': 9, 'LaunchTemplateData': {'ImageId': 'ami-current'}}]}
        with patch('handler.run_canary', return_value={'passed': True}) as run_canary:
            handler.lambda_handler({'action': 'canary', 'run_type': 'baseline'}, None)
        run_canary.assert_called_once_with('baseline', 9)

    def test_capacity_action_runs_the_fast_loop_only(self):
        # The capacity action must publish metrics and scale, but never reach
        # the slow AMI discovery or candidate canary.
        with patch('handler.maintain_capacity', return_value={'ready_slots': 0}) as cap, \
             patch('handler.resolve_recommended_ami') as ami, \
             patch('handler.run_candidate_canary') as canary:
            handler.lambda_handler({'action': 'capacity'}, None)
        cap.assert_called_once_with()
        ami.assert_not_called()
        canary.assert_not_called()


class TestCapacityLoop(FleetControllerTestCase):
    """The fast loop publishes capacity metrics on its own short schedule."""

    def test_capacity_emits_ready_and_overdue_without_touching_ami_state(self):
        with patch('handler.resolve_recommended_ami') as ami, \
             patch('builtins.print') as printed:
            result = handler.maintain_capacity()
        ami.assert_not_called()
        emitted = {
            json.loads(call.args[0]).get('event'): json.loads(call.args[0])
            for call in printed.call_args_list if call.args
        }
        self.assertIn('fleet_capacity', emitted)
        record = emitted['fleet_capacity']
        self.assertIn('ReadySlots', record)
        self.assertIn('OverdueHosts', record)
        # Low-cardinality dimensions only, matching the other fleet metrics.
        self.assertEqual(record['_aws']['CloudWatchMetrics'][0]['Dimensions'],
                         [['Environment', 'Region']])
        self.assertIn('instances', result)



class TestHostLaunch(FleetControllerTestCase):
    """The host launch call is where two silent misconfigurations hid."""

    def setUp(self):
        super().setUp()
        self.mock_ec2.run_instances.return_value = {'Instances': [{'InstanceId': 'i-1'}]}
        self.bootstrap = patch('handler.canary_user_data', return_value='#!/usr/bin/env bash\ntrue\n')
        self.bootstrap.start()

    def tearDown(self):
        self.bootstrap.stop()
        super().tearDown()

    def test_user_data_is_plain_text_not_base64(self):
        # botocore registers base64_encode_user_data on
        # before-parameter-build.ec2.RunInstances, so encoding here too would
        # be applied twice and cloud-init would ignore the result.
        handler.launch_canary_host('run-1', 7)
        user_data = self.mock_ec2.run_instances.call_args[1]['UserData']
        self.assertTrue(user_data.startswith('#!'))

    def test_host_gets_an_explicit_private_subnet_and_node_security_group(self):
        # The launch template declares network_interfaces without a subnet
        # (the ASG supplies them), so a bare RunInstances would fall back to
        # the default VPC.
        handler.launch_canary_host('run-1', 7)
        interfaces = self.mock_ec2.run_instances.call_args[1]['NetworkInterfaces']
        self.assertEqual(interfaces[0]['SubnetId'], 'subnet-aaa')
        self.assertEqual(interfaces[0]['Groups'], ['sg-node'])
        self.assertFalse(interfaces[0]['AssociatePublicIpAddress'])

    def test_host_launches_from_the_exact_template_version(self):
        handler.launch_canary_host('run-1', 7)
        kwargs = self.mock_ec2.run_instances.call_args[1]
        self.assertEqual(kwargs['LaunchTemplate']['Version'], '7')
        tags = {tag['Key']: tag['Value'] for tag in kwargs['TagSpecifications'][0]['Tags']}
        self.assertEqual(tags['BoundaryCanary'], 'test-canary')

    def test_missing_subnets_fail_closed(self):
        with patch('handler.subnet_ids', return_value=[]):
            with self.assertRaises(handler.CanaryError) as raised:
                handler.launch_canary_host('run-1', 7)
        self.assertEqual(raised.exception.stage, handler.STAGE_HOST_LAUNCH)
        self.mock_ec2.run_instances.assert_not_called()


class TestImageDigestResolution(FleetControllerTestCase):
    """The canary must run a digest, never a moving tag."""

    def _response(self, digest):
        response = MagicMock()
        response.headers.get.return_value = digest
        response.read.return_value = b'{"token": "t"}'
        response.__enter__ = lambda self_: self_
        response.__exit__ = lambda *args: False
        return response

    def test_resolves_tag_to_digest(self):
        with patch('urllib.request.urlopen', return_value=self._response('sha256:' + 'a' * 64)):
            resolved = handler.resolve_image_digest('public.ecr.aws/amazonlinux/amazonlinux:2023')
        self.assertEqual(
            resolved, 'public.ecr.aws/amazonlinux/amazonlinux@sha256:' + 'a' * 64)

    def test_missing_digest_header_fails_closed(self):
        with patch('urllib.request.urlopen', return_value=self._response(None)):
            with self.assertRaises(handler.CanaryError) as raised:
                handler.resolve_image_digest('public.ecr.aws/amazonlinux/amazonlinux:2023')
        self.assertEqual(raised.exception.stage, handler.STAGE_IMAGE_RESOLUTION)

    def test_non_sha256_digest_is_rejected(self):
        with patch('urllib.request.urlopen', return_value=self._response('md5:abc')):
            with self.assertRaises(handler.CanaryError):
                handler.resolve_image_digest('public.ecr.aws/amazonlinux/amazonlinux:2023')

    def test_network_failure_fails_closed_without_falling_back_to_the_tag(self):
        import urllib.error
        with patch('urllib.request.urlopen', side_effect=urllib.error.URLError('down')):
            with self.assertRaises(handler.CanaryError) as raised:
                handler.resolve_image_digest('public.ecr.aws/amazonlinux/amazonlinux:2023')
        self.assertEqual(raised.exception.stage, handler.STAGE_IMAGE_RESOLUTION)

    def test_already_pinned_reference_is_returned_unchanged(self):
        pinned = 'public.ecr.aws/amazonlinux/amazonlinux@sha256:' + 'b' * 64
        self.assertEqual(handler.resolve_image_digest(pinned), pinned)

    def test_tagless_reference_is_rejected(self):
        with self.assertRaises(handler.CanaryError):
            handler.resolve_image_digest('public.ecr.aws/amazonlinux/amazonlinux')


class TestFailureStagePreservation(FleetControllerTestCase):
    """A cleanup failure must not overwrite the stage that caused a failure."""

    def test_original_stage_survives_a_teardown_failure(self):
        with patch('handler.resolve_image_digest',
                   side_effect=handler.CanaryError(handler.STAGE_IMAGE_RESOLUTION, 'boom')), \
             patch('handler.teardown_canary', return_value=False), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('baseline', 4)

        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], handler.STAGE_IMAGE_RESOLUTION)
        _, _, context = emit.call_args[0]
        self.assertEqual(context['FailureStage'], handler.STAGE_IMAGE_RESOLUTION)

    def test_unexpected_error_still_emits_a_terminal_result(self):
        # A KeyError from an unparsed AWS response must not swallow the run:
        # a missing result is indistinguishable from a dead controller.
        with patch('handler.resolve_image_digest', side_effect=KeyError('Instances')), \
             patch('handler.teardown_canary', return_value=True), \
             patch('handler.emit_metrics') as emit:
            result = handler.run_canary('baseline', 4)

        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], handler.STAGE_INTERNAL)
        emit.assert_called_once()
        metrics, _, _ = emit.call_args[0]
        self.assertEqual(metrics['CanaryCompleted'], 1)
        self.assertEqual(metrics['CanaryFailure'], 1)


class TestCandidateRetries(FleetControllerTestCase):
    """Retries are bounded, and a pass short-circuits them."""

    class _Context:
        def __init__(self, seconds):
            self.seconds = seconds

        def get_remaining_time_in_millis(self):
            return self.seconds * 1000

    def test_retries_stop_at_the_configured_bound(self):
        with patch('handler.run_canary',
                   return_value={'passed': False, 'stage': handler.STAGE_TIMEOUT}) as run_canary:
            result = handler.run_candidate_canary(5, self._Context(10_000))
        self.assertEqual(run_canary.call_count, handler.CANARY_MAX_RETRIES)
        self.assertFalse(result['passed'])

    def test_a_pass_stops_retrying(self):
        with patch('handler.run_canary',
                   return_value={'passed': True, 'stage': 'none'}) as run_canary:
            result = handler.run_candidate_canary(5, self._Context(10_000))
        self.assertEqual(run_canary.call_count, 1)
        self.assertTrue(result['passed'])

    def test_no_attempt_is_started_without_budget_to_finish_it(self):
        with patch('handler.run_canary') as run_canary:
            result = handler.run_candidate_canary(5, self._Context(30))
        run_canary.assert_not_called()
        self.assertFalse(result['passed'])


class TestCandidateVersionReuse(FleetControllerTestCase):
    """A stale candidate must not resurrect superseded template data."""

    def _default(self):
        return {
            'VersionNumber': 8,
            'LaunchTemplateData': {'ImageId': 'ami-current', 'InstanceType': 'm7i.large'},
        }

    def test_reuses_a_matching_newer_version(self):
        self.mock_ec2.get_paginator.return_value.paginate.return_value = [{
            'LaunchTemplateVersions': [{
                'VersionNumber': 9,
                'LaunchTemplateData': {'ImageId': 'ami-new', 'InstanceType': 'm7i.large'},
            }],
        }]
        self.assertEqual(handler.find_candidate_version('ami-new', self._default()), 9)

    def test_ignores_a_version_older_than_the_default(self):
        self.mock_ec2.get_paginator.return_value.paginate.return_value = [{
            'LaunchTemplateVersions': [{
                'VersionNumber': 7,
                'LaunchTemplateData': {'ImageId': 'ami-new', 'InstanceType': 'm7i.large'},
            }],
        }]
        self.assertIsNone(handler.find_candidate_version('ami-new', self._default()))

    def test_ignores_a_version_that_differs_beyond_the_ami(self):
        self.mock_ec2.get_paginator.return_value.paginate.return_value = [{
            'LaunchTemplateVersions': [{
                'VersionNumber': 9,
                'LaunchTemplateData': {'ImageId': 'ami-new', 'InstanceType': 'm6i.large'},
            }],
        }]
        self.assertIsNone(handler.find_candidate_version('ami-new', self._default()))


class TestReadySlotScaleOut(FleetControllerTestCase):
    """The slot signal is bounded and deduplicated against pending capacity."""

    def _instances(self, ready):
        return [
            {'status': 'ACTIVE', 'agentConnected': True,
             'runningTasksCount': 0, 'pendingTasksCount': 0}
            for _ in range(ready)
        ]

    def test_no_scale_out_when_the_floor_is_met(self):
        handler.maintain_ready_slots(self._instances(2))
        self.mock_asg.set_desired_capacity.assert_not_called()

    def test_scales_out_when_no_host_is_ready(self):
        self.mock_asg.describe_auto_scaling_groups.return_value = {'AutoScalingGroups': [{
            'DesiredCapacity': 0, 'MaxSize': 4, 'Instances': [],
        }]}
        added = handler.maintain_ready_slots(self._instances(0))
        self.assertEqual(added, 1)
        self.assertEqual(
            self.mock_asg.set_desired_capacity.call_args[1]['DesiredCapacity'], 1)

    def test_pending_capacity_is_not_double_counted(self):
        self.mock_asg.describe_auto_scaling_groups.return_value = {'AutoScalingGroups': [{
            'DesiredCapacity': 2, 'MaxSize': 4,
            'Instances': [{'LifecycleState': 'InService'}],
        }]}
        self.assertEqual(handler.maintain_ready_slots(self._instances(0)), 0)
        self.mock_asg.set_desired_capacity.assert_not_called()

    def test_scale_out_is_capped_by_the_group_maximum(self):
        self.mock_asg.describe_auto_scaling_groups.return_value = {'AutoScalingGroups': [{
            'DesiredCapacity': 4, 'MaxSize': 4,
            'Instances': [{'LifecycleState': 'InService'} for _ in range(4)],
        }]}
        self.assertEqual(handler.maintain_ready_slots(self._instances(0)), 0)
        self.mock_asg.set_desired_capacity.assert_not_called()


class TestDrainSelection(FleetControllerTestCase):
    """Rollout drains outdated hosts, bounded, and never stops a task."""

    def _host(self, instance_id, status='ACTIVE'):
        return {'containerInstanceArn': f'arn/ci/{instance_id}', 'ec2InstanceId': instance_id,
                'status': status, 'runningTasksCount': 0, 'pendingTasksCount': 0}

    def test_hosts_on_the_promoted_ami_are_left_alone(self):
        self.mock_ec2.describe_instances.return_value = {'Reservations': [{'Instances': [
            {'InstanceId': 'i-1', 'ImageId': 'ami-promoted'}]}]}
        self.assertEqual(handler.select_hosts_to_drain([self._host('i-1')], 'ami-promoted'), [])

    def test_outdated_hosts_are_selected(self):
        self.mock_ec2.describe_instances.return_value = {'Reservations': [{'Instances': [
            {'InstanceId': 'i-1', 'ImageId': 'ami-old'}]}]}
        selected = handler.select_hosts_to_drain([self._host('i-1')], 'ami-promoted')
        self.assertEqual([host['ec2InstanceId'] for host in selected], ['i-1'])

    def test_selection_is_bounded_by_the_rollout_batch(self):
        hosts = [self._host(f'i-{n}') for n in range(5)]
        self.mock_ec2.describe_instances.return_value = {'Reservations': [{'Instances': [
            {'InstanceId': f'i-{n}', 'ImageId': 'ami-old'} for n in range(5)]}]}
        selected = handler.select_hosts_to_drain(hosts, 'ami-promoted')
        self.assertEqual(len(selected), handler.ROLLOUT_BATCH)

    def test_draining_hosts_are_not_reselected(self):
        self.mock_ec2.describe_instances.return_value = {'Reservations': [{'Instances': [
            {'InstanceId': 'i-1', 'ImageId': 'ami-old'}]}]}
        self.assertEqual(
            handler.select_hosts_to_drain([self._host('i-1', status='DRAINING')], 'ami-promoted'),
            [])

    def test_draining_never_stops_a_task(self):
        handler.drain_instance(self._host('i-1'))
        self.mock_ecs.update_container_instances_state.assert_called_once()
        self.mock_ecs.stop_task.assert_not_called()


class TestRetirementUsesFreshState(FleetControllerTestCase):
    """The busy check must re-read after draining, not trust a snapshot."""

    def test_a_task_that_lands_during_the_drain_blocks_termination(self):
        stale = {'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
                 'status': 'ACTIVE', 'runningTasksCount': 0, 'pendingTasksCount': 0}
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': 1, 'pendingTasksCount': 0,
        }]}
        self.assertFalse(handler.retire_instance(stale))
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_not_called()

    def test_unreadable_state_is_treated_as_busy(self):
        stale = {'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
                 'status': 'DRAINING', 'runningTasksCount': 0, 'pendingTasksCount': 0}
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': []}
        self.assertFalse(handler.retire_instance(stale))
        self.mock_asg.terminate_instance_in_auto_scaling_group.assert_not_called()


class TestTerminatingHeartbeat(FleetControllerTestCase):
    """A single EventBridge delivery is not enough to protect a busy host."""

    def test_busy_terminating_host_is_reheartbeated_each_reconcile(self):
        self.mock_asg.describe_auto_scaling_instances.return_value = {'AutoScalingInstances': [{
            'InstanceId': 'i-1', 'AutoScalingGroupName': 'test-asg',
            'LifecycleState': 'Terminating:Wait',
        }]}
        self.mock_asg.describe_lifecycle_hooks.return_value = {'LifecycleHooks': [{
            'LifecycleHookName': 'hook',
            'LifecycleTransition': 'autoscaling:EC2_INSTANCE_TERMINATING',
        }]}
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': ['arn/ci/1']}]
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': 1, 'pendingTasksCount': 0,
        }]}

        self.assertEqual(handler.heartbeat_terminating_hosts(), 1)
        self.mock_asg.record_lifecycle_action_heartbeat.assert_called_once()

    def test_idle_terminating_host_is_not_heartbeated(self):
        self.mock_asg.describe_auto_scaling_instances.return_value = {'AutoScalingInstances': [{
            'InstanceId': 'i-1', 'AutoScalingGroupName': 'test-asg',
            'LifecycleState': 'Terminating:Wait',
        }]}
        self.mock_asg.describe_lifecycle_hooks.return_value = {'LifecycleHooks': [{
            'LifecycleHookName': 'hook',
            'LifecycleTransition': 'autoscaling:EC2_INSTANCE_TERMINATING',
        }]}
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': ['arn/ci/1']}]
        self.mock_ecs.describe_container_instances.return_value = {'containerInstances': [{
            'containerInstanceArn': 'arn/ci/1', 'ec2InstanceId': 'i-1',
            'status': 'DRAINING', 'runningTasksCount': 0, 'pendingTasksCount': 0,
        }]}

        self.assertEqual(handler.heartbeat_terminating_hosts(), 0)
        self.mock_asg.record_lifecycle_action_heartbeat.assert_not_called()

    def test_unknown_cluster_state_is_heartbeated_rather_than_abandoned(self):
        self.mock_asg.describe_auto_scaling_instances.return_value = {'AutoScalingInstances': [{
            'InstanceId': 'i-unknown', 'AutoScalingGroupName': 'test-asg',
            'LifecycleState': 'Terminating:Wait',
        }]}
        self.mock_asg.describe_lifecycle_hooks.return_value = {'LifecycleHooks': [{
            'LifecycleHookName': 'hook',
            'LifecycleTransition': 'autoscaling:EC2_INSTANCE_TERMINATING',
        }]}
        self.mock_ecs.get_paginator.return_value.paginate.return_value = [
            {'containerInstanceArns': []}]

        self.assertEqual(handler.heartbeat_terminating_hosts(), 1)


class TestOverdueHosts(FleetControllerTestCase):
    """The overdue metric must be real, not a hard-coded zero."""

    def test_counts_hosts_past_the_patch_window(self):
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)
        instances = [
            {'registeredAt': now - timedelta(days=handler.MAX_HOST_AGE_DAYS + 5)},
            {'registeredAt': now - timedelta(days=1)},
            {},
        ]
        self.assertEqual(handler.overdue_host_count(instances, now=now), 1)


if __name__ == '__main__':
    unittest.main()
