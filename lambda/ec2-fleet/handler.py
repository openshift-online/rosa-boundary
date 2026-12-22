"""
AWS Lambda fleet controller for the ROSA Boundary ECS-on-EC2 session pool.

Responsibilities:
  * watch the AWS-published ECS-optimized Amazon Linux 2023 AMI,
  * prove a candidate AMI with a disposable S3 Files canary before promoting
    it to a numbered launch-template version,
  * roll hosts over session-aware, retiring a host only once its task has
    reached STOPPED,
  * publish fleet telemetry the scaling policies and alarms depend on.

Design notes that matter for review:

  * This is an idempotent reconciler, not an event processor. Every
    invocation reads AWS state and drives toward the desired state, so a
    duplicate EventBridge delivery, a missed event or a cold start after an
    outage all converge. No controller-owned datastore exists, and none is
    needed: there is no DynamoDB table and no S3 coordination object.

  * The controller never promotes an AMI it has not proven. Every path that
    cannot establish a pass - a failed canary, a timeout, an unverifiable
    placement, an exhausted retry budget - leaves the last known-good
    launch-template version active and raises an alarm. Failure is never
    silently treated as success.

  * The controller cannot start or stop an investigation session. Its ECS
    RunTask and StopTask grants are confined to the canary cluster.

  * Sessions do not run on this pool yet. Fail-closed, exactly-once host
    consumption is not implemented, so create-investigation refuses the EC2
    backend. SESSION_PLACEMENT_ENABLED records that.

  * Known limitation, deliberately not papered over: on
    autoscaling:EC2_INSTANCE_TERMINATING, AWS treats BOTH CONTINUE and
    ABANDON as "allow the instance to terminate" - ABANDON only skips
    remaining hooks. A lifecycle hook therefore delays a termination, it does
    not veto one. The controller re-heartbeats busy hosts on every reconcile
    to extend that delay, but a host carrying a session can still be
    terminated if the heartbeat budget is exhausted. See
    docs/runbooks/ec2-session-pool.md; this is one of the reasons session
    placement on EC2 stays disabled.
"""

import json
import logging
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import boto3
from botocore.config import Config as BotocoreConfig
from botocore.exceptions import BotoCoreError, ClientError

import host_admission

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_RETRY_CONFIG = BotocoreConfig(
    connect_timeout=5,
    read_timeout=20,
    retries={'max_attempts': 3, 'mode': 'standard'},
)

_ENDPOINT = os.environ.get('LOCALSTACK_ENDPOINT')

ec2 = boto3.client('ec2', endpoint_url=_ENDPOINT, config=_RETRY_CONFIG)
ecs = boto3.client('ecs', endpoint_url=_ENDPOINT, config=_RETRY_CONFIG)
ssm = boto3.client('ssm', endpoint_url=_ENDPOINT, config=_RETRY_CONFIG)
autoscaling = boto3.client('autoscaling', endpoint_url=_ENDPOINT, config=_RETRY_CONFIG)
dynamodb = boto3.client('dynamodb', endpoint_url=_ENDPOINT, config=_RETRY_CONFIG)

METRIC_NAMESPACE = os.environ.get('METRIC_NAMESPACE', 'ROSABoundary')
ENVIRONMENT = os.environ.get('ENVIRONMENT', 'dev')
REGION = os.environ.get('AWS_REGION_NAME') or os.environ.get('AWS_REGION', 'us-east-1')

ECS_CLUSTER = os.environ.get('ECS_CLUSTER', '')
CANARY_CLUSTER = os.environ.get('CANARY_CLUSTER', '')
CANARY_NAME = os.environ.get('CANARY_NAME', '')
ASG_NAME = os.environ.get('ASG_NAME', '')
LAUNCH_TEMPLATE_ID = os.environ.get('LAUNCH_TEMPLATE_ID', '')
SSM_AMI_PARAMETER = os.environ.get('SSM_AMI_PARAMETER', '')
EXPECTED_ARCHITECTURE = os.environ.get('EXPECTED_ARCHITECTURE', 'x86_64')

CANARY_IMAGE = os.environ.get('CANARY_IMAGE', '')
CANARY_FILE_SYSTEM_ID = os.environ.get('CANARY_FILE_SYSTEM_ID', '')
# s3filesVolumeConfiguration requires the file-system ARN, not the fs- id.
CANARY_FILE_SYSTEM_ARN = os.environ.get('CANARY_FILE_SYSTEM_ARN', '')
CANARY_FIXTURE_PATH = os.environ.get('CANARY_FIXTURE_PATH', '/mnt/canary/fixture.txt')
CANARY_FIXTURE_SHA256 = os.environ.get('CANARY_FIXTURE_SHA256', '')
CANARY_TASK_ROLE_ARN = os.environ.get('CANARY_TASK_ROLE_ARN', '')
CANARY_EXEC_ROLE_ARN = os.environ.get('CANARY_EXEC_ROLE_ARN', '')
CANARY_TASK_SG = os.environ.get('CANARY_TASK_SG', '')
CANARY_LOG_GROUP = os.environ.get('CANARY_LOG_GROUP', '')
POOL_NODE_SG = os.environ.get('POOL_NODE_SG', '')

READY_SLOT_FLOOR = int(os.environ.get('READY_SLOT_FLOOR', '1'))
ROLLOUT_BATCH = int(os.environ.get('ROLLOUT_BATCH', '1'))
MAX_HOST_AGE_DAYS = int(os.environ.get('MAX_HOST_AGE_DAYS', '30'))
POOL_MAX_SIZE = int(os.environ.get('POOL_MAX_SIZE', '4'))
CANARY_MAX_RETRIES = int(os.environ.get('CANARY_MAX_RETRIES', '3'))
SESSION_PLACEMENT_ENABLED = os.environ.get('SESSION_PLACEMENT_ENABLED', 'false').lower() == 'true'
HOST_ADMISSION_TABLE = os.environ.get('HOST_ADMISSION_TABLE', '')
# A host claimed this long ago that still carries no task is treated as an
# orphaned claim (create-investigation died between claim and launch) and is
# retired. Comfortably longer than a launch so a mid-launch host is never swept.
CLAIM_STALE_SECONDS = int(os.environ.get('CLAIM_STALE_SECONDS', str(15 * 60)))
HOST_RETIRED_TTL_SECONDS = int(os.environ.get('HOST_RETIRED_TTL_SECONDS', str(7 * 24 * 3600)))

CANARY_TAG_KEY = 'BoundaryCanary'

# The canary host boots the SAME bootstrap script as a session host, rendered
# by Terraform from deploy/regional/ec2-bootstrap.sh.tftpl with the canary
# cluster and pool attribute substituted, and shipped inside this ZIP. Running
# the real bootstrap is the point: `dnf install amazon-cloudwatch-agent` and
# the ECS hardening flags are the steps most likely to break on an AMI bump,
# and a canary that skipped them would pass while real hosts failed.
CANARY_BOOTSTRAP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     'canary_bootstrap.sh')

# Bounded, mutually exclusive failure stages. Kept short and closed so the
# stage can be a log field without turning into a high-cardinality label.
STAGE_NONE = 'none'
STAGE_IMAGE_RESOLUTION = 'image_resolution'
STAGE_HOST_LAUNCH = 'host_launch'
STAGE_TASK_START = 'task_start'
STAGE_MOUNT_READ = 'mount_read'
STAGE_FIXTURE_MISMATCH = 'fixture_mismatch'
STAGE_TIMEOUT = 'timeout'
STAGE_CLEANUP = 'cleanup'
STAGE_INTERNAL = 'internal_error'

_HOST_REGISTRATION_TIMEOUT = 300
_TASK_COMPLETION_TIMEOUT = 420
_POLL_INTERVAL = 10
# Leave room after a canary for teardown and the terminal metric.
_INVOCATION_RESERVE_SECONDS = 90


class CanaryError(Exception):
    """A canary run failed at a known stage."""

    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage


def subnet_ids() -> List[str]:
    raw = os.environ.get('CANARY_SUBNET_IDS', '')
    return [value for value in raw.split(',') if value]


def remaining_seconds(context: Any) -> float:
    """Seconds of Lambda budget left, or a generous default outside Lambda."""
    try:
        return context.get_remaining_time_in_millis() / 1000.0
    except AttributeError:
        return float(_TASK_COMPLETION_TIMEOUT + _INVOCATION_RESERVE_SECONDS)


def emit_metrics(metrics: Dict[str, float], dimensions: Dict[str, str],
                 context_fields: Optional[Dict[str, Any]] = None) -> None:
    """Publish EMF to the repository's ROSABoundary namespace.

    Dimensions stay deliberately low cardinality: environment, region and run
    type only. Run IDs, AMI IDs, template versions, container digests and
    host/task IDs are context fields in the structured log, never dimensions,
    because each distinct value would otherwise create a separate metric.
    """
    record: Dict[str, Any] = {
        '_aws': {
            'Timestamp': time.time_ns() // 1_000_000,
            'CloudWatchMetrics': [{
                'Namespace': METRIC_NAMESPACE,
                'Dimensions': [sorted(dimensions.keys())],
                'Metrics': [
                    {'Name': name, 'Unit': 'Seconds' if name.endswith('Seconds') else 'Count'}
                    for name in metrics
                ],
            }],
        },
        **dimensions,
        **metrics,
    }
    if context_fields:
        record.update({k: v for k, v in context_fields.items() if v is not None})
    print(json.dumps(record), flush=True)


def resolve_recommended_ami() -> str:
    """Read the AWS-published recommended AMI id from SSM."""
    response = ssm.get_parameter(Name=SSM_AMI_PARAMETER)
    image_id = response['Parameter']['Value']
    if not image_id.startswith('ami-'):
        raise ValueError(f'SSM parameter did not return an AMI id: {image_id!r}')
    return image_id


def validate_ami(image_id: str) -> Dict[str, Any]:
    """Confirm the AMI is an available AWS-published image of the expected
    architecture.

    An AMI that cannot be validated is never promoted. The architecture check
    is load-bearing rather than cosmetic: the published session image is
    x86_64 only, so an arm64 host would boot and then fail to run any session.
    """
    response = ec2.describe_images(ImageIds=[image_id])
    images = response.get('Images', [])
    if len(images) != 1:
        raise ValueError(f'Expected exactly one image for {image_id}, got {len(images)}')
    image = images[0]

    if image.get('State') != 'available':
        raise ValueError(f'AMI {image_id} is {image.get("State")!r}, not available')

    architecture = image.get('Architecture')
    if architecture != EXPECTED_ARCHITECTURE:
        raise ValueError(
            f'AMI {image_id} is {architecture!r}; the published session image is '
            f'{EXPECTED_ARCHITECTURE} only'
        )

    # Publisher check. AWS-published ECS-optimized AMIs are owned by Amazon
    # and marked as such; an image that is not, is not promoted.
    alias = image.get('ImageOwnerAlias')
    if alias != 'amazon':
        raise ValueError(f'AMI {image_id} owner alias is {alias!r}, expected "amazon"')

    return image


def describe_default_version() -> Dict[str, Any]:
    """Return the launch template's default version record."""
    response = ec2.describe_launch_template_versions(
        LaunchTemplateId=LAUNCH_TEMPLATE_ID,
        Versions=['$Default'],
    )
    versions = response.get('LaunchTemplateVersions', [])
    if not versions:
        raise ValueError(f'Launch template {LAUNCH_TEMPLATE_ID} has no default version')
    return versions[0]


def current_default_version() -> Tuple[int, Optional[str]]:
    """Return the launch template's default version number and its AMI."""
    version = describe_default_version()
    return int(version['VersionNumber']), version.get('LaunchTemplateData', {}).get('ImageId')


def create_candidate_version(image_id: str) -> int:
    """Create a numbered launch-template version for a candidate AMI.

    The new version is NOT made default here. Promotion is a separate step
    that only runs after a canary pass, so an unproven candidate can never
    become the version new hosts launch from.
    """
    response = ec2.create_launch_template_version(
        LaunchTemplateId=LAUNCH_TEMPLATE_ID,
        SourceVersion='$Default',
        VersionDescription=f'candidate {image_id}',
        LaunchTemplateData={'ImageId': image_id},
    )
    return int(response['LaunchTemplateVersion']['VersionNumber'])


def find_candidate_version(image_id: str, default_version: Dict[str, Any]) -> Optional[int]:
    """Return a reusable candidate version for this AMI, if one exists.

    Makes candidate creation idempotent so a duplicate delivery or a retry
    does not accumulate near-identical versions.

    A version is only reusable when it is NEWER than the current default and
    identical to it apart from the AMI. Matching on the AMI alone would let a
    stale candidate - created before Terraform changed the bootstrap or the
    instance type - be promoted later and silently revert that change.
    """
    default_number = int(default_version['VersionNumber'])
    baseline = dict(default_version.get('LaunchTemplateData', {}))
    baseline.pop('ImageId', None)

    paginator = ec2.get_paginator('describe_launch_template_versions')
    for page in paginator.paginate(LaunchTemplateId=LAUNCH_TEMPLATE_ID):
        for version in page.get('LaunchTemplateVersions', []):
            number = int(version['VersionNumber'])
            if number <= default_number:
                continue
            data = dict(version.get('LaunchTemplateData', {}))
            if data.pop('ImageId', None) != image_id:
                continue
            if data == baseline:
                return number
    return None


def promote_version(version_number: int, previous_version: int, image_id: str) -> None:
    """Make a proven candidate version the default.

    Only ever called after a candidate canary pass. The previous version is
    recorded in the log so a rollback has an explicit target; versions are
    never deleted, so the last known-good one remains available.
    """
    ec2.modify_launch_template(
        LaunchTemplateId=LAUNCH_TEMPLATE_ID,
        DefaultVersion=str(version_number),
    )
    logger.info(
        'Promoted launch template %s to version %s (AMI %s); previous good version %s',
        LAUNCH_TEMPLATE_ID, version_number, image_id, previous_version,
    )


def resolve_image_digest(image_reference: str, timeout: int = 15) -> str:
    """Resolve a moving public ECR tag to an immutable digest.

    The canary runs AWS's official Amazon Linux 2023 base container. Resolving
    the tag once per run and reusing the digest for every retry means a
    republish midway through a run cannot change what was tested, and the run
    records exactly which bytes it validated.

    Uses the OCI distribution API over HTTPS. A failure here fails the run at
    the image_resolution stage; it never falls back to the moving tag.
    """
    if '/' not in image_reference:
        raise CanaryError(STAGE_IMAGE_RESOLUTION, f'Unparseable image reference {image_reference!r}')

    registry, _, remainder = image_reference.partition('/')
    if '@' in remainder:
        return image_reference

    repository, _, tag = remainder.rpartition(':')
    if not repository or not tag:
        raise CanaryError(STAGE_IMAGE_RESOLUTION, f'Image reference {image_reference!r} has no tag')

    try:
        token_url = f'https://{registry}/token/?scope=repository:{repository}:pull'
        with urllib.request.urlopen(token_url, timeout=timeout) as response:  # nosec B310
            token = json.loads(response.read().decode('utf-8'))['token']

        manifest_url = f'https://{registry}/v2/{repository}/manifests/{tag}'
        request = urllib.request.Request(manifest_url, method='HEAD')
        request.add_header('Authorization', f'Bearer {token}')
        request.add_header(
            'Accept',
            'application/vnd.oci.image.index.v1+json,'
            'application/vnd.docker.distribution.manifest.list.v2+json,'
            'application/vnd.oci.image.manifest.v1+json,'
            'application/vnd.docker.distribution.manifest.v2+json',
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            # urllib.error.URLError is an OSError; json.JSONDecodeError is a
            # ValueError. Both are covered by the tuple below.
            digest = response.headers.get('Docker-Content-Digest')
    except (OSError, KeyError, ValueError) as error:
        raise CanaryError(STAGE_IMAGE_RESOLUTION, f'Could not resolve {image_reference}: {error}') from error

    if not digest or not digest.startswith('sha256:'):
        raise CanaryError(
            STAGE_IMAGE_RESOLUTION,
            f'Registry returned no usable Docker-Content-Digest for {image_reference}',
        )

    return f'{registry}/{repository}@{digest}'


def canary_user_data() -> str:
    """Return the canary host bootstrap, as plain text.

    Deliberately NOT base64-encoded: botocore registers base64_encode_user_data
    on before-parameter-build.ec2.RunInstances, so encoding here would be
    applied twice and cloud-init would silently ignore the result. (The
    asymmetry is real - LaunchTemplateData.UserData must be pre-encoded,
    RunInstances UserData must not be.)
    """
    with open(CANARY_BOOTSTRAP_FILE, 'r', encoding='utf-8') as handle:
        return handle.read()


def launch_canary_host(run_id: str, template_version: int) -> str:
    """Launch one disposable canary instance from an exact template version.

    The launch template declares network_interfaces without a subnet, because
    the autoscaling group supplies subnets. A bare RunInstances from it would
    therefore fall back to the default VPC, so device 0 is overridden here
    with an explicit subnet and the pool node security group. A top-level
    SubnetId cannot be combined with a template that defines network
    interfaces, which is why this is an interface override.
    """
    subnets = subnet_ids()
    if not subnets:
        raise CanaryError(STAGE_HOST_LAUNCH, 'No canary subnets are configured')
    if not POOL_NODE_SG:
        raise CanaryError(STAGE_HOST_LAUNCH, 'No canary host security group is configured')

    try:
        response = ec2.run_instances(
            MinCount=1,
            MaxCount=1,
            LaunchTemplate={
                'LaunchTemplateId': LAUNCH_TEMPLATE_ID,
                'Version': str(template_version),
            },
            UserData=canary_user_data(),
            NetworkInterfaces=[{
                'DeviceIndex': 0,
                'SubnetId': subnets[0],
                'AssociatePublicIpAddress': False,
                'DeleteOnTermination': True,
                'Groups': [POOL_NODE_SG],
            }],
            TagSpecifications=[{
                'ResourceType': 'instance',
                'Tags': [
                    {'Key': CANARY_TAG_KEY, 'Value': CANARY_NAME},
                    {'Key': 'BoundaryCanaryRun', 'Value': run_id},
                    {'Key': 'BoundaryPool', 'Value': 'canary'},
                    {'Key': 'Name', 'Value': f'{CANARY_CLUSTER}-{run_id}'},
                ],
            }],
        )
    except (ClientError, BotoCoreError) as error:
        raise CanaryError(STAGE_HOST_LAUNCH, f'RunInstances failed: {error}') from error

    return response['Instances'][0]['InstanceId']


def wait_for_container_instance(instance_id: str, deadline: float) -> str:
    """Wait for the canary host to register with the canary cluster.

    Returns the container instance ARN for logging. Placement uses the EC2
    instance id the caller already holds: the last ARN segment is the
    container-instance UUID, which `ec2InstanceId ==` would never match.
    """
    while time.time() < deadline:
        try:
            listed = ecs.list_container_instances(cluster=CANARY_CLUSTER, status='ACTIVE')
            arns = listed.get('containerInstanceArns', [])
            if arns:
                described = ecs.describe_container_instances(
                    cluster=CANARY_CLUSTER, containerInstances=arns)
                for container_instance in described.get('containerInstances', []):
                    if container_instance.get('ec2InstanceId') == instance_id:
                        return container_instance['containerInstanceArn']
        except (ClientError, BotoCoreError) as error:
            logger.warning('Waiting for canary host %s: %s', instance_id, error)
        time.sleep(min(_POLL_INTERVAL, max(0, deadline - time.time())))

    raise CanaryError(STAGE_HOST_LAUNCH, f'Canary host {instance_id} never registered with ECS')


def register_canary_task_definition(run_id: str, image_digest: str) -> str:
    """Register a per-run canary task definition pinned to the resolved digest.

    The fixture is mounted READ-ONLY through a native ECS s3filesVolume. The
    container reads it through the mount path and compares bytes; an S3 API
    read would not prove the mount works and is deliberately not used - the
    canary task role carries no s3:GetObject grant at all.
    """
    command = (
        'set -eu; '
        f'test -r "{CANARY_FIXTURE_PATH}"; '
        f'actual=$(sha256sum "{CANARY_FIXTURE_PATH}" | cut -d" " -f1); '
        f'test "$actual" = "{CANARY_FIXTURE_SHA256}"'
    )

    try:
        response = ecs.register_task_definition(
            family=f'{CANARY_CLUSTER}-{run_id}',
            requiresCompatibilities=['EC2'],
            networkMode='awsvpc',
            cpu='512',
            memory='1024',
            taskRoleArn=CANARY_TASK_ROLE_ARN,
            executionRoleArn=CANARY_EXEC_ROLE_ARN,
            runtimePlatform={
                'cpuArchitecture': EXPECTED_ARCHITECTURE.upper(),
                'operatingSystemFamily': 'LINUX',
            },
            volumes=[{
                'name': 'canary-content',
                's3filesVolumeConfiguration': {
                    'fileSystemArn': CANARY_FILE_SYSTEM_ARN,
                    'rootDirectory': '/',
                },
            }],
            containerDefinitions=[{
                'name': 'canary',
                'image': image_digest,
                'essential': True,
                'command': ['sh', '-c', command],
                'readonlyRootFilesystem': True,
                'mountPoints': [{
                    'sourceVolume': 'canary-content',
                    'containerPath': os.path.dirname(CANARY_FIXTURE_PATH),
                    'readOnly': True,
                }],
                'logConfiguration': {
                    'logDriver': 'awslogs',
                    'options': {
                        'awslogs-group': CANARY_LOG_GROUP,
                        'awslogs-region': REGION,
                        'awslogs-stream-prefix': 'ami-canary',
                    },
                },
            }],
        )
    except (ClientError, BotoCoreError) as error:
        raise CanaryError(STAGE_TASK_START, f'RegisterTaskDefinition failed: {error}') from error

    return response['taskDefinition']['taskDefinitionArn']


def run_canary_task(task_definition_arn: str, ec2_instance_id: str, run_id: str) -> str:
    """Place the canary task on the expected host, with no fallback."""
    try:
        response = ecs.run_task(
            cluster=CANARY_CLUSTER,
            taskDefinition=task_definition_arn,
            launchType='EC2',
            startedBy=f'ami-canary-{run_id}'[:36],
            placementConstraints=[{
                'type': 'memberOf',
                'expression': f'ec2InstanceId == {ec2_instance_id}',
            }],
            networkConfiguration={
                'awsvpcConfiguration': {
                    'subnets': subnet_ids(),
                    'securityGroups': [CANARY_TASK_SG],
                    'assignPublicIp': 'DISABLED',
                },
            },
        )
    except (ClientError, BotoCoreError) as error:
        raise CanaryError(STAGE_TASK_START, f'RunTask failed: {error}') from error

    failures = response.get('failures') or []
    tasks = response.get('tasks') or []
    if failures or not tasks:
        raise CanaryError(STAGE_TASK_START, f'Canary task was not placed: {failures}')

    return tasks[0]['taskArn']


def await_canary_result(task_arn: str, deadline: float) -> None:
    """Wait for the canary container to exit and interpret its exit code.

    An unverified outcome is a failure. A task that stopped without reporting
    an exit code, or that the API stops describing, does not count as a pass.
    """
    while time.time() < deadline:
        try:
            described = ecs.describe_tasks(cluster=CANARY_CLUSTER, tasks=[task_arn])
        except (ClientError, BotoCoreError) as error:
            raise CanaryError(STAGE_MOUNT_READ, f'DescribeTasks failed: {error}') from error

        tasks = described.get('tasks') or []
        if not tasks:
            raise CanaryError(STAGE_MOUNT_READ, 'Canary task disappeared before reporting a result')

        task = tasks[0]
        if task.get('lastStatus') == 'STOPPED':
            containers = task.get('containers') or []
            if not containers or 'exitCode' not in containers[0]:
                raise CanaryError(
                    STAGE_MOUNT_READ,
                    f'Canary stopped without an exit code: {task.get("stoppedReason")}',
                )
            exit_code = containers[0]['exitCode']
            if exit_code == 0:
                return
            # A non-zero exit means the container started and the check ran:
            # either the mount was unreadable or the bytes did not match.
            raise CanaryError(
                STAGE_FIXTURE_MISMATCH,
                f'Canary check failed with exit code {exit_code}: {task.get("stoppedReason")}',
            )
        time.sleep(min(_POLL_INTERVAL, max(0, deadline - time.time())))

    raise CanaryError(STAGE_TIMEOUT, 'Canary did not finish before its deadline')


def teardown_canary(instance_id: Optional[str], task_arn: Optional[str],
                    task_definition_arn: Optional[str]) -> bool:
    """Tear down everything a run created, on every outcome.

    Returns False when some resource could not be removed, so the caller can
    report a cleanup failure. The next reconcile re-attempts leftovers; a
    canary host is never left to linger silently.
    """
    clean = True

    if task_arn:
        try:
            ecs.stop_task(cluster=CANARY_CLUSTER, task=task_arn, reason='Canary run complete')
        except (ClientError, BotoCoreError) as error:
            logger.warning('Could not stop canary task %s: %s', task_arn, error)
            clean = False

    if task_definition_arn:
        try:
            ecs.deregister_task_definition(taskDefinition=task_definition_arn)
        except (ClientError, BotoCoreError) as error:
            logger.warning('Could not deregister %s: %s', task_definition_arn, error)
            clean = False

    if instance_id:
        try:
            ec2.terminate_instances(InstanceIds=[instance_id])
        except (ClientError, BotoCoreError) as error:
            logger.error('Could not terminate canary host %s: %s', instance_id, error)
            clean = False

    return clean


def reap_orphaned_canary_hosts() -> int:
    """Terminate canary hosts left behind by an earlier interrupted run."""
    terminated = 0
    try:
        described = ec2.describe_instances(Filters=[
            {'Name': f'tag:{CANARY_TAG_KEY}', 'Values': ['*']},
            {'Name': 'instance-state-name', 'Values': ['pending', 'running', 'stopped']},
        ])
    except (ClientError, BotoCoreError) as error:
        logger.warning('Could not enumerate canary hosts: %s', error)
        return 0

    for reservation in described.get('Reservations', []):
        for instance in reservation.get('Instances', []):
            instance_id = instance['InstanceId']
            try:
                ec2.terminate_instances(InstanceIds=[instance_id])
                terminated += 1
                logger.info('Terminated orphaned canary host %s', instance_id)
            except (ClientError, BotoCoreError) as error:
                logger.error('Could not terminate orphaned canary host %s: %s', instance_id, error)

    return terminated


def reap_orphaned_canary_task_defs() -> int:
    """Deregister canary task definitions left ACTIVE by an interrupted run.

    teardown_canary deregisters the per-run task def on every normal path, but a
    controller killed between registration and teardown leaks an ACTIVE def, and
    reap_orphaned_canary_hosts only reaped the hosts. With reserved concurrency 1
    no canary is in flight when this runs (and the candidate canary registers its
    def later in the same invocation), so any ACTIVE canary-family def observed
    here is orphaned. Canary families are prefixed with the canary cluster name.
    """
    deregistered = 0
    try:
        paginator = ecs.get_paginator('list_task_definitions')
        for page in paginator.paginate(familyPrefix=f'{CANARY_CLUSTER}-', status='ACTIVE'):
            for arn in page.get('taskDefinitionArns', []):
                try:
                    ecs.deregister_task_definition(taskDefinition=arn)
                    deregistered += 1
                    logger.info('Deregistered orphaned canary task def %s', arn)
                except (ClientError, BotoCoreError) as error:
                    logger.error('Could not deregister canary task def %s: %s', arn, error)
    except (ClientError, BotoCoreError) as error:
        logger.warning('Could not enumerate canary task defs: %s', error)
    return deregistered


def run_canary(run_type: str, template_version: int) -> Dict[str, Any]:
    """Run one logical canary and emit exactly one terminal result.

    Every exit path - including an unexpected error - publishes a terminal
    metric from the finally block, so "no result" is always a missing-data
    alarm rather than an unnoticed silent failure.
    """
    run_id = f'{run_type}-{int(time.time())}'
    started = time.time()
    deadline = started + _TASK_COMPLETION_TIMEOUT

    instance_id: Optional[str] = None
    task_arn: Optional[str] = None
    task_definition_arn: Optional[str] = None
    image_digest: Optional[str] = None
    container_instance_arn: Optional[str] = None
    stage = STAGE_NONE
    passed = False
    mount_read_seconds: Optional[float] = None

    try:
        try:
            image_digest = resolve_image_digest(CANARY_IMAGE)
            instance_id = launch_canary_host(run_id, template_version)
            container_instance_arn = wait_for_container_instance(
                instance_id, min(deadline, started + _HOST_REGISTRATION_TIMEOUT))
            task_definition_arn = register_canary_task_definition(run_id, image_digest)
            task_arn = run_canary_task(task_definition_arn, instance_id, run_id)

            mount_started = time.time()
            await_canary_result(task_arn, deadline)
            # Combined container start plus mount and read: ECS does not
            # expose the mount separately, so this is labelled as a combined
            # measurement rather than presented as a pure mount latency.
            mount_read_seconds = time.time() - mount_started
            passed = True
        except CanaryError as error:
            stage = error.stage
            logger.error('Canary %s failed at %s: %s', run_id, stage, error)
        except Exception as error:  # noqa: BLE001 - a terminal result is mandatory
            stage = STAGE_INTERNAL
            logger.exception('Canary %s failed unexpectedly: %s', run_id, error)
        finally:
            if not teardown_canary(instance_id, task_arn, task_definition_arn):
                # Cleanup failure never upgrades a failure into a pass, and
                # must not overwrite the stage that actually caused a failure.
                if passed:
                    stage = STAGE_CLEANUP
                passed = False
    finally:
        duration = time.time() - started
        metrics: Dict[str, float] = {
            'CanaryCompleted': 1,
            'CanaryFailure': 0 if passed else 1,
            'CanaryDurationSeconds': duration,
        }
        if mount_read_seconds is not None:
            metrics['CanaryMountReadSeconds'] = mount_read_seconds

        emit_metrics(
            metrics,
            {'Environment': ENVIRONMENT, 'Region': REGION, 'RunType': run_type},
            {
                'event': 'ami_canary_result',
                'RunID': run_id,
                'FailureStage': stage,
                'LaunchTemplateVersion': template_version,
                'ContainerDigest': image_digest,
                'CanaryInstanceID': instance_id,
                'CanaryTaskArn': task_arn,
                'ContainerInstanceArn': container_instance_arn,
                'MountReadTimingIsCombined': True,
                'Passed': passed,
            },
        )

    return {'run_id': run_id, 'passed': passed, 'stage': stage, 'duration': duration}


def run_candidate_canary(template_version: int, context: Any) -> Dict[str, Any]:
    """Run a candidate canary, retrying within the invocation budget.

    Retries are bounded by CANARY_MAX_RETRIES and by the remaining Lambda
    time: an attempt is only started if there is room to finish it and still
    publish the result. Exhausting the budget leaves the promoted version
    active; the next scheduled reconcile tries again.
    """
    attempts = 0
    result: Dict[str, Any] = {'passed': False, 'stage': STAGE_NONE, 'attempts': 0}

    while attempts < max(1, CANARY_MAX_RETRIES):
        if remaining_seconds(context) < _TASK_COMPLETION_TIMEOUT + _INVOCATION_RESERVE_SECONDS:
            logger.warning(
                'Stopping candidate canary attempts after %s: not enough invocation budget '
                'to finish another run', attempts)
            break
        attempts += 1
        result = run_canary('candidate', template_version)
        result['attempts'] = attempts
        if result['passed']:
            return result

    result['attempts'] = attempts
    return result


def describe_pool_instances() -> List[Dict[str, Any]]:
    """Return ECS container instances in the session pool cluster."""
    instances: List[Dict[str, Any]] = []
    paginator = ecs.get_paginator('list_container_instances')
    for page in paginator.paginate(cluster=ECS_CLUSTER):
        arns = page.get('containerInstanceArns', [])
        if not arns:
            continue
        described = ecs.describe_container_instances(cluster=ECS_CLUSTER, containerInstances=arns)
        instances.extend(described.get('containerInstances', []))
    return instances


def instance_task_count(instance: Dict[str, Any]) -> int:
    return instance.get('runningTasksCount', 0) + instance.get('pendingTasksCount', 0)


def register_fresh_hosts(instances: List[Dict[str, Any]]) -> int:
    """Record newly observed pool hosts as FRESH (controller-owned, idempotent).

    A host must have a FRESH row before create-investigation can claim it; a host
    with no row is never placeable. The write is conditional on the row not yet
    existing, so re-observation never resets a CLAIMED/USED/RETIRED host, and a
    failure here only delays a host becoming placeable (fail-closed), never
    makes a used host reusable. Only ACTIVE, agent-connected hosts are
    registered; anything else is not a candidate for placement.
    """
    if not HOST_ADMISSION_TABLE:
        return 0
    created = 0
    for instance in instances:
        if instance.get('status') != 'ACTIVE' or not instance.get('agentConnected'):
            continue
        instance_id = instance.get('ec2InstanceId')
        if not instance_id:
            continue
        try:
            if host_admission.register_fresh(
                dynamodb, HOST_ADMISSION_TABLE, instance_id, cluster_id=ECS_CLUSTER
            ):
                created += 1
        except (ClientError, BotoCoreError) as error:
            logger.warning('Could not register FRESH host %s: %s', instance_id, error)
    return created


def host_admission_rows() -> Optional[Dict[str, Dict[str, Any]]]:
    """Return every host-admission row, or None when admission is not active.

    A read failure fails closed to an empty mapping: no host is proven FRESH, so
    none is advertised as ready and none is swept on a guess. That can over-scale
    (leak capacity) but never reuses a host or terminates one on bad data.
    """
    if not HOST_ADMISSION_TABLE:
        return None
    try:
        return host_admission.all_hosts(dynamodb, HOST_ADMISSION_TABLE)
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not read host-admission rows; treating none as FRESH: %s', error)
        return {}


def fresh_ids_from_rows(rows: Optional[Dict[str, Dict[str, Any]]]) -> Optional[Set[str]]:
    """Derive the set of FRESH instance ids from scanned rows."""
    if rows is None:
        return None
    return {
        instance_id for instance_id, item in rows.items()
        if host_admission.host_state(item) == host_admission.FRESH
    }


def sweep_host_lifecycle(
    instances: List[Dict[str, Any]],
    rows: Dict[str, Dict[str, Any]],
    now: Optional[float] = None,
) -> int:
    """Advance host-admission state and retire hosts that are done, fail-closed.

    For each live pool host:
      * carrying a task while CLAIMED -> promote to USED (backstops the creator's
        best-effort confirmation; a busy host is never retired here);
      * USED with no task -> the session has ended: write RETIRED, then retire;
      * CLAIMED with no task, claimed long enough ago to be an orphaned claim ->
        RETIRED, then retire;
      * already RETIRED -> terminate (idempotent; the row stays RETIRED).

    FRESH hosts, busy hosts and recently CLAIMED (still-launching) hosts are left
    alone. Retirement is authorized by the RETIRED row, and a termination failure
    leaves the row RETIRED - a leak, never a reuse.
    """
    now = now if now is not None else time.time()
    retired = 0
    by_arn = {
        i['ec2InstanceId']: i for i in instances
        if i.get('ec2InstanceId') and i.get('status') in ('ACTIVE', 'DRAINING')
    }
    for instance_id, instance in by_arn.items():
        item = rows.get(instance_id)
        state = host_admission.host_state(item)
        busy = instance_task_count(instance) > 0

        if state == host_admission.CLAIMED and busy:
            if host_admission.observe_task(dynamodb, HOST_ADMISSION_TABLE, instance_id):
                logger.info('Promoted host %s CLAIMED -> USED (task observed)', instance_id)
            continue
        if busy:
            continue

        retire_this = False
        if state == host_admission.USED:
            retire_this = True
        elif state == host_admission.RETIRED:
            retire_this = True
        elif state == host_admission.CLAIMED:
            claimed_at = host_admission.claimed_at_epoch(item) or 0
            retire_this = (now - claimed_at) >= CLAIM_STALE_SECONDS

        if not retire_this:
            continue

        # Authorize termination with a RETIRED row before terminating; a failed
        # write leaves the host unplaceable anyway (not FRESH) and is retried.
        if state != host_admission.RETIRED:
            try:
                host_admission.retire_host(
                    dynamodb, HOST_ADMISSION_TABLE, instance_id,
                    ttl_epoch=int(now) + HOST_RETIRED_TTL_SECONDS)
            except (ClientError, BotoCoreError) as error:
                logger.error('Could not mark host %s RETIRED: %s', instance_id, error)
                continue
        if retire_instance(instance):
            retired += 1
    return retired


def ready_slot_count(
    instances: List[Dict[str, Any]],
    fresh_ids: Optional[Set[str]] = None,
) -> int:
    """Hosts that are active, registered, idle and still FRESH.

    When host-admission is active (``fresh_ids`` provided) a host only counts as
    ready if the admission table still records it FRESH. This closes the reuse
    window: a host whose session has stopped is CLAIMED/USED/RETIRED, not FRESH,
    so it never re-advertises as a ready slot even though ECS shows zero tasks.
    A host with no row is not in ``fresh_ids`` and so is never ready (fail
    closed). With ``fresh_ids`` None (pool/admission off) the legacy count
    applies and nothing changes.
    """
    return sum(
        1 for instance in instances
        if instance.get('status') == 'ACTIVE'
        and instance.get('agentConnected')
        and instance_task_count(instance) == 0
        and (fresh_ids is None or instance.get('ec2InstanceId') in fresh_ids)
    )


def overdue_host_count(instances: List[Dict[str, Any]], now: Optional[datetime] = None) -> int:
    """Hosts registered longer ago than the agreed patch window."""
    now = now or datetime.now(timezone.utc)
    overdue = 0
    for instance in instances:
        registered = instance.get('registeredAt')
        if not isinstance(registered, datetime):
            continue
        if (now - registered).days > MAX_HOST_AGE_DAYS:
            overdue += 1
    return overdue


def instance_images(ec2_instance_ids: List[str]) -> Dict[str, str]:
    """Map EC2 instance id to the AMI it booted from."""
    if not ec2_instance_ids:
        return {}
    images: Dict[str, str] = {}
    try:
        described = ec2.describe_instances(InstanceIds=ec2_instance_ids)
    except (ClientError, BotoCoreError) as error:
        logger.warning('Could not describe pool instances: %s', error)
        return {}
    for reservation in described.get('Reservations', []):
        for instance in reservation.get('Instances', []):
            images[instance['InstanceId']] = instance.get('ImageId', '')
    return images


def select_hosts_to_drain(instances: List[Dict[str, Any]], promoted_image_id: Optional[str],
                          now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Choose ACTIVE hosts that should stop admitting work.

    A host is selected when it is running an AMI other than the promoted one,
    or when it is older than the agreed patch window. Selection is bounded by
    ROLLOUT_BATCH so a rollout replaces capacity gradually rather than
    emptying the pool.

    Draining only stops NEW placement; a selected host that is carrying a task
    keeps it until it stops. Nothing here terminates anything.
    """
    now = now or datetime.now(timezone.utc)
    active = [instance for instance in instances if instance.get('status') == 'ACTIVE']
    images = instance_images([
        instance['ec2InstanceId'] for instance in active if instance.get('ec2InstanceId')
    ])

    selected = []
    for instance in active:
        ec2_instance_id = instance.get('ec2InstanceId')
        if not ec2_instance_id:
            continue
        booted = images.get(ec2_instance_id)
        outdated = bool(promoted_image_id and booted and booted != promoted_image_id)
        registered = instance.get('registeredAt')
        aged = (
            isinstance(registered, datetime)
            and (now - registered).days > MAX_HOST_AGE_DAYS
        )
        if outdated or aged:
            selected.append(instance)

    return selected[:max(1, ROLLOUT_BATCH)]


def drain_instance(instance: Dict[str, Any]) -> bool:
    """Stop new placement on a host. Never stops a running task."""
    try:
        ecs.update_container_instances_state(
            cluster=ECS_CLUSTER,
            containerInstances=[instance['containerInstanceArn']],
            status='DRAINING',
        )
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not drain %s: %s', instance['containerInstanceArn'], error)
        return False
    logger.info('Draining host %s', instance.get('ec2InstanceId'))
    return True


def refresh_instance(container_instance_arn: str) -> Optional[Dict[str, Any]]:
    """Re-read one container instance so a decision uses current task counts."""
    try:
        described = ecs.describe_container_instances(
            cluster=ECS_CLUSTER, containerInstances=[container_instance_arn])
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not re-describe %s: %s', container_instance_arn, error)
        return None
    instances = described.get('containerInstances') or []
    return instances[0] if instances else None


def retire_instance(instance: Dict[str, Any]) -> bool:
    """Retire one host once its task has reached STOPPED.

    Retirement order matters. The host is set to DRAINING first so ECS stops
    scheduling onto it - note that draining does NOT stop or migrate a
    standalone task, so the wait below is required rather than decorative.

    The busy check deliberately re-reads the container instance AFTER the
    drain. Deciding from the pre-drain snapshot would miss a task that landed
    between the describe and the drain, and that host would then be
    terminated with a session on it. An unreadable state is treated as busy.

    Returns True when the host was terminated, False when work remains and
    the next reconcile should look again. A host that still has a task is
    left completely alone: no stop is ever issued to a session.
    """
    container_instance_arn = instance['containerInstanceArn']

    if instance.get('status') != 'DRAINING':
        if not drain_instance(instance):
            return False

    current = refresh_instance(container_instance_arn)
    if current is None:
        return False

    busy = instance_task_count(current)
    if busy > 0:
        logger.info('Host %s still carries %s task(s); leaving it alone',
                    current.get('ec2InstanceId'), busy)
        return False

    ec2_instance_id = current.get('ec2InstanceId')
    if not ec2_instance_id:
        return False

    try:
        autoscaling.set_instance_protection(
            AutoScalingGroupName=ASG_NAME,
            InstanceIds=[ec2_instance_id],
            ProtectedFromScaleIn=False,
        )
        autoscaling.terminate_instance_in_auto_scaling_group(
            InstanceId=ec2_instance_id,
            ShouldDecrementDesiredCapacity=False,
        )
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not retire %s: %s', ec2_instance_id, error)
        return False

    logger.info('Retired host %s', ec2_instance_id)
    return True


def maintain_ready_slots(
    instances: List[Dict[str, Any]],
    fresh_ids: Optional[Set[str]] = None,
) -> int:
    """Raise desired capacity when too few hosts are ready to take work.

    CPU and memory target tracking cannot see a burst of low-utilisation
    sessions or a pool with no free host, so this adds a bounded slot signal.
    The increase is deduplicated against capacity that is already on its way
    (desired minus in-service) and capped by the group's maximum, so a slow
    launch cannot drive runaway scale-out. The ready signal is free-FRESH, not
    free-of-tasks, so a pool of used hosts still scales out fresh capacity.
    """
    ready = ready_slot_count(instances, fresh_ids)
    if ready >= READY_SLOT_FLOOR:
        return 0

    try:
        described = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=[ASG_NAME])
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not read the pool autoscaling group: %s', error)
        return 0

    groups = described.get('AutoScalingGroups') or []
    if not groups:
        logger.error('Autoscaling group %s not found', ASG_NAME)
        return 0

    group = groups[0]
    desired = int(group.get('DesiredCapacity', 0))
    max_size = min(int(group.get('MaxSize', POOL_MAX_SIZE)), POOL_MAX_SIZE)
    in_service = sum(
        1 for member in group.get('Instances', [])
        if member.get('LifecycleState') == 'InService'
    )
    pending = max(0, desired - in_service)
    deficit = max(0, READY_SLOT_FLOOR - ready - pending)
    if deficit == 0:
        return 0

    target = min(desired + deficit, max_size)
    if target <= desired:
        logger.info('Pool is at its maximum size (%s); not scaling out', max_size)
        return 0

    try:
        autoscaling.set_desired_capacity(
            AutoScalingGroupName=ASG_NAME,
            DesiredCapacity=target,
            HonorCooldown=False,
        )
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not raise desired capacity to %s: %s', target, error)
        return 0

    logger.info('Raised desired capacity from %s to %s (ready=%s, pending=%s)',
                desired, target, ready, pending)
    return target - desired


def heartbeat_terminating_hosts() -> int:
    """Re-extend the termination hook for hosts that still carry work.

    EventBridge delivers the terminate-lifecycle event once, so a single
    heartbeat from the event handler would cap the wait at one hook timeout.
    This re-heartbeats on every reconcile.

    This EXTENDS a termination, it does not prevent one: for
    EC2_INSTANCE_TERMINATING, AWS treats both CONTINUE and ABANDON as
    permission to terminate. A host can still be lost if the heartbeat budget
    runs out, which is recorded as a known limitation in the runbook.
    """
    extended = 0
    try:
        described = autoscaling.describe_auto_scaling_instances()
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not enumerate autoscaling instances: %s', error)
        return 0

    waiting = [
        member for member in described.get('AutoScalingInstances', [])
        if member.get('AutoScalingGroupName') == ASG_NAME
        and str(member.get('LifecycleState', '')).startswith('Terminating:Wait')
    ]
    if not waiting:
        return 0

    try:
        hooks = autoscaling.describe_lifecycle_hooks(AutoScalingGroupName=ASG_NAME)
        hook_names = [
            hook['LifecycleHookName'] for hook in hooks.get('LifecycleHooks', [])
            if hook.get('LifecycleTransition') == 'autoscaling:EC2_INSTANCE_TERMINATING'
        ]
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not read lifecycle hooks: %s', error)
        return 0

    pool = {
        instance.get('ec2InstanceId'): instance
        for instance in _safe_pool_instances()
    }

    for member in waiting:
        instance_id = member['InstanceId']
        instance = pool.get(instance_id)
        # Unknown state is treated as busy: extend rather than let the hook
        # run down on a host that might be carrying a session.
        if instance is not None and instance_task_count(instance) == 0:
            continue
        for hook_name in hook_names:
            try:
                autoscaling.record_lifecycle_action_heartbeat(
                    AutoScalingGroupName=ASG_NAME,
                    LifecycleHookName=hook_name,
                    InstanceId=instance_id,
                )
                extended += 1
            except (ClientError, BotoCoreError) as error:
                logger.error('Heartbeat failed for %s on %s: %s', instance_id, hook_name, error)

    return extended


def _safe_pool_instances() -> List[Dict[str, Any]]:
    try:
        return describe_pool_instances()
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not describe pool instances: %s', error)
        return []


def handle_lifecycle(event: Dict[str, Any]) -> Dict[str, Any]:
    """Backstop for a termination this controller did not initiate.

    While a task is still running the controller heartbeats to extend the
    wait; it completes the action only once the host is idle. Subsequent
    reconciles keep extending, because EventBridge delivers this event once.

    An unreadable cluster state is treated as busy and heartbeated, rather
    than being allowed to fall through to the hook's expiry.
    """
    detail = event.get('detail', {}) if isinstance(event, dict) else {}
    instance_id = detail.get('EC2InstanceId')
    hook_name = detail.get('LifecycleHookName')
    token = detail.get('LifecycleActionToken')
    if not instance_id or not hook_name:
        return {'handled': False, 'reason': 'incomplete lifecycle event'}

    action_target = {'LifecycleActionToken': token} if token else {'InstanceId': instance_id}

    matching = [
        instance for instance in _safe_pool_instances()
        if instance.get('ec2InstanceId') == instance_id
    ]
    busy = sum(instance_task_count(instance) for instance in matching)

    if busy > 0:
        try:
            autoscaling.record_lifecycle_action_heartbeat(
                AutoScalingGroupName=ASG_NAME,
                LifecycleHookName=hook_name,
                **action_target,
            )
        except (ClientError, BotoCoreError) as error:
            logger.error('Heartbeat failed for %s: %s', instance_id, error)
        return {'handled': True, 'instance_id': instance_id, 'busy': busy, 'completed': False}

    try:
        autoscaling.complete_lifecycle_action(
            AutoScalingGroupName=ASG_NAME,
            LifecycleHookName=hook_name,
            LifecycleActionResult='CONTINUE',
            **action_target,
        )
    except (ClientError, BotoCoreError) as error:
        logger.error('Could not complete lifecycle action for %s: %s', instance_id, error)
        return {'handled': True, 'instance_id': instance_id, 'completed': False}

    return {'handled': True, 'instance_id': instance_id, 'busy': 0, 'completed': True}


def maintain_capacity() -> Dict[str, Any]:
    """Fast control loop: reap, heartbeat, sample capacity, scale out, retire.

    Runs on the short ec2_capacity_reconcile_schedule so ReadySlots and
    OverdueHosts are published often enough to drive their alarms. A metric
    emitted once per slow AMI reconcile cannot satisfy a short alarm window, and
    treating those gaps as breaching makes the no-ready-slots alarm fire on the
    emission cadence rather than on real saturation. The slow reconcile calls
    this first, then handles AMI promotion.

    Capacity is only ever added here (and in the slow reconcile); scale-in stays
    the retirement path's job, so running this every minute can never remove a
    host that is carrying work.
    """
    result: Dict[str, Any] = {
        'orphans_reaped': reap_orphaned_canary_hosts(),
        'canary_task_defs_reaped': reap_orphaned_canary_task_defs(),
        'heartbeats': heartbeat_terminating_hosts(),
        'retired': 0,
    }

    instances = _safe_pool_instances()
    result['registered_fresh'] = register_fresh_hosts(instances)
    rows = host_admission_rows()
    fresh_ids = fresh_ids_from_rows(rows)
    if rows is not None:
        result['retired'] += sweep_host_lifecycle(instances, rows)
    ready = ready_slot_count(instances, fresh_ids)
    overdue = overdue_host_count(instances)
    result['scaled_out'] = maintain_ready_slots(instances, fresh_ids)

    for instance in [i for i in instances if i.get('status') == 'DRAINING'][:ROLLOUT_BATCH]:
        if retire_instance(instance):
            result['retired'] += 1

    emit_metrics(
        {'ReadySlots': ready, 'OverdueHosts': overdue},
        {'Environment': ENVIRONMENT, 'Region': REGION},
        {'event': 'fleet_capacity', 'SessionPlacementEnabled': SESSION_PLACEMENT_ENABLED},
    )

    result['ready_slots'] = ready
    result['overdue'] = overdue
    return result


def reconcile(context: Any = None) -> Dict[str, Any]:
    """Validate the published AMI, prove and promote candidates, retire hosts.

    The fast capacity loop (reap, heartbeat, scale out, retire, and the
    ReadySlots/OverdueHosts metrics) runs in maintain_capacity; this adds the
    slow, 6-hourly work: AMI discovery, the candidate canary, promotion and
    AMI-driven draining.
    """
    capacity = maintain_capacity()
    result: Dict[str, Any] = {
        'promoted': False,
        'promotion_blocked': False,
        'drained': 0,
        'retired': capacity['retired'],
        'scaled_out': capacity['scaled_out'],
        'orphans_reaped': capacity['orphans_reaped'],
        'heartbeats': capacity['heartbeats'],
    }
    # Re-read instances after maintain_capacity: it may have scaled out or
    # retired hosts, and AMI-driven draining below must act on the post-capacity
    # view. The extra DescribeContainerInstances is negligible at the 6-hourly
    # reconcile cadence (maintain_capacity runs standalone on the fast loop).
    instances = _safe_pool_instances()

    current_version: Optional[int] = None
    current_image: Optional[str] = None
    published: Optional[str] = None

    try:
        default_version = describe_default_version()
        current_version = int(default_version['VersionNumber'])
        current_image = default_version.get('LaunchTemplateData', {}).get('ImageId')
        published = resolve_recommended_ami()
    except (ClientError, BotoCoreError, ValueError, KeyError) as error:
        logger.error('Could not determine AMI state: %s', error)
        emit_metrics(
            {'PromotionBlocked': 1},
            {'Environment': ENVIRONMENT, 'Region': REGION},
            {'event': 'fleet_reconcile', 'Error': str(error)},
        )
        result['promotion_blocked'] = True
        return result

    if published != current_image:
        try:
            validate_ami(published)
            candidate_version = find_candidate_version(published, default_version)
            if candidate_version is None:
                candidate_version = create_candidate_version(published)
            canary = run_candidate_canary(candidate_version, context)
            if canary['passed']:
                promote_version(candidate_version, current_version, published)
                result['promoted'] = True
                result['promoted_version'] = candidate_version
                current_image = published
            else:
                result['promotion_blocked'] = True
                logger.error(
                    'Candidate AMI %s failed its canary at %s after %s attempt(s); '
                    'leaving version %s active',
                    published, canary.get('stage'), canary.get('attempts'), current_version,
                )
        except Exception as error:  # noqa: BLE001 - promotion state must always be published
            result['promotion_blocked'] = True
            logger.exception('Candidate promotion for %s abandoned: %s', published, error)

    # Roll hosts onto the promoted AMI, and retire hosts past the patch
    # window. Draining only stops new placement; retirement waits for STOPPED.
    try:
        for instance in select_hosts_to_drain(instances, current_image):
            if drain_instance(instance):
                result['drained'] += 1
    except (ClientError, BotoCoreError, KeyError) as error:
        logger.error('Could not select hosts to drain: %s', error)

    emit_metrics(
        {'PromotionBlocked': 1 if result['promotion_blocked'] else 0},
        {'Environment': ENVIRONMENT, 'Region': REGION},
        {
            'event': 'fleet_reconcile',
            'CurrentAmi': current_image,
            'PublishedAmi': published,
            'DefaultVersion': current_version,
            'RetiredHosts': result['retired'],
            'DrainedHosts': result['drained'],
            'ScaledOutBy': result['scaled_out'],
            'SessionPlacementEnabled': SESSION_PLACEMENT_ENABLED,
        },
    )

    return result


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """Dispatch a scheduled action or an ASG lifecycle event."""
    if not isinstance(event, dict):
        return {'error': 'unsupported event payload'}

    if event.get('source') == 'aws.autoscaling':
        return handle_lifecycle(event)

    action = event.get('action', 'reconcile')

    if action == 'canary':
        run_type = event.get('run_type', 'baseline')
        if run_type != 'baseline':
            # Candidate runs are owned by reconcile, which holds the
            # promotion decision. Accepting one here would let a candidate
            # result be produced without anything acting on it.
            return {'error': 'candidate canary runs are driven by reconcile'}
        try:
            version, _ = current_default_version()
        except (ClientError, BotoCoreError, ValueError, KeyError) as error:
            logger.error('Could not read the promoted launch template version: %s', error)
            return {'error': str(error)}
        return run_canary('baseline', version)

    if action == 'capacity':
        return maintain_capacity()

    if action == 'reconcile':
        return reconcile(context)

    return {'error': f'unknown action {action!r}'}
