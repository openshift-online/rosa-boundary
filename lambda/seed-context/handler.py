"""Seed a newly created investigation without waiting for its first session."""

import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone

import boto3
from aws_lambda_powertools.utilities.typing import LambdaContext
from aws_lambda_powertools.utilities.validation import validate

import boundary_observability as observability

MOUNT = '/mnt/efs'
SRE_OWNER = (1000, 1000)
logger = observability.get_logger('boundary-seed-context')
IDENTIFIER = {'type': 'string', 'pattern': r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'}
REQUEST = {
    'type': 'object', 'additionalProperties': False,
    'required': ['cluster_id', 'investigation_id', 'access_point_id'],
    'properties': {
        'cluster_id': IDENTIFIER, 'investigation_id': IDENTIFIER,
        'access_point_id': {'type': 'string', 'pattern': '^fsap-[0-9a-f]{17}$'},
    },
}


@contextmanager
def directory(name, parent=None, *, owner=None, exclusive=False):
    """Walk one component at a time; never follow workspace symlinks."""
    created = False
    if parent is not None:
        try:
            os.mkdir(name, 0o755, dir_fd=parent)
            created = True
        except FileExistsError:
            if exclusive:
                raise
    fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if created and owner is not None:
            os.fchown(fd, *owner)
        yield fd
    finally:
        os.close(fd)


def write_file(directory_fd, name, content):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=directory_fd)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(content)
        os.fchown(fd, *SRE_OWNER)


def seed(cluster_id, investigation_id):
    # EFS normally creates the investigation directory on first AP mount.
    # PagerDuty investigations may not have a session yet.
    with (directory(MOUNT) as root,
          directory(cluster_id, root) as cluster,
          directory(investigation_id, cluster, owner=SRE_OWNER) as home,
          directory('context', home, exclusive=True) as context):
        snapshot = {'cluster_id': cluster_id, 'captured_at': datetime.now(timezone.utc).isoformat()}
        write_file(context, 'cluster.json', json.dumps(snapshot) + '\n')
        write_file(context, 'INDEX.md', '# Investigation context\n\n'
                   '- `cluster.json`: Cluster ID supplied at creation and UTC capture time.\n')
        os.fchown(context, *SRE_OWNER)


def active_workspace(cluster_id, investigation_id, access_point_id):
    """Do not recreate a retired workspace on delayed delivery."""
    # IAM scopes DescribeAccessPoints to the filesystem, not individual APs.
    filesystem = os.environ['EFS_FILE_SYSTEM_ID']
    pages = boto3.client('efs').get_paginator('describe_access_points')
    ap = next((point for page in pages.paginate(FileSystemId=filesystem)
               for point in page['AccessPoints'] if point['AccessPointId'] == access_point_id), None)
    if not ap:
        return False
    tags = {tag['Key']: tag['Value'] for tag in ap['Tags']}
    return (
        ap['FileSystemId'] == filesystem
        and ap['LifeCycleState'] == 'available'
        and ap['RootDirectory']['Path'] == f'/{cluster_id}/{investigation_id}'
        and tags.get('ManagedBy') == 'rosa-boundary-lambda'
        and tags.get('BoundaryResource') == 'investigation'
        and tags.get('ClusterID') == cluster_id
        and tags.get('InvestigationID') == investigation_id
        and 'AuditCloseSeal' not in tags and 'AuditCloseRequest' not in tags
    )


def lambda_handler(event: dict, context: LambdaContext) -> None:
    observability.bind_invocation(logger, context)
    stage = 'validate'
    try:
        validate(event=event, schema=REQUEST)
        stage = 'describe'
        if active_workspace(**event):
            stage = 'write'
            seed(event['cluster_id'], event['investigation_id'])
            logger.info('Investigation context seeded')
    except FileExistsError:
        logger.info('Context already exists; skipping')
    except Exception as error:
        raise RuntimeError(f'Investigation context seeding failed: {stage} {type(error).__name__}') from None
