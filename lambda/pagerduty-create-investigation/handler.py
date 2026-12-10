"""Create a regional PagerDuty investigation without admitting an SRE session.

AWS IAM authorizes invocation. This function creates the EFS access point only;
the PagerDuty incident tag records what created it, not who may start or close a session.
An incident has one name. Reuse it only for the same PagerDuty incident;
if another investigation owns the name, leave it alone.
"""

import os
from contextlib import suppress
from typing import Literal, TypedDict

import boto3
from aws_lambda_powertools.utilities.typing import LambdaContext
from aws_lambda_powertools.utilities.validation import validate
from botocore.exceptions import ClientError

import boundary_observability as observability
from investigation_store import (
    MANAGED_BY_LAMBDA,
    create_investigation_access_point,
    find_existing_access_point,
    require_durable_admission,
)


SERVICE = 'boundary-pagerduty-create-investigation'
logger = observability.get_logger(SERVICE)
REQUEST_SCHEMA = {
    'type': 'object',
    'additionalProperties': False,
    'required': ['cluster_id', 'incident_id'],
    'properties': {
        'cluster_id': {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'},
        # Leave room for the 'pd-' prefix in Boundary's 64-character identifier.
        'incident_id': {'type': 'string', 'pattern': '^[A-Z0-9]{1,61}$'},
    },
}


class InvestigationCreated(TypedDict):
    access_point_id: str
    investigation_id: str


class NameCollision(TypedDict):
    investigation_id: str
    status: Literal['name_collision']


def lambda_handler(event: dict, context: LambdaContext) -> InvestigationCreated | NameCollision:
    observability.bind_invocation(logger, context)
    try:
        validate(event=event, schema=REQUEST_SCHEMA)
        cluster_id = event['cluster_id']
        incident_id = event['incident_id']

        investigation_id = f'pd-{incident_id}'
        if len(f'/{cluster_id}/{investigation_id}') > 100:
            raise ValueError('Investigation EFS path is too long')

        observability.append_context(logger, cluster_id=cluster_id, incident_id=incident_id)
        filesystem_id = os.environ['EFS_FILESYSTEM_ID']
        admission_client = boto3.client('s3')
        efs = boto3.client('efs')

        # A closed ID stays retired even after its access point has been deleted.
        require_durable_admission(admission_client, cluster_id, investigation_id)
        access_point = find_existing_access_point(efs, filesystem_id, cluster_id, investigation_id)
        if access_point is None:
            # A close request can appear during the EFS lookup.
            require_durable_admission(admission_client, cluster_id, investigation_id)
            access_point = create_investigation_access_point(
                efs, filesystem_id, cluster_id, investigation_id,
                {'PagerDutyIncidentID': incident_id})

        # EFS can return the human access point when a human wins the create race.
        tags = {tag['Key']: tag['Value'] for tag in access_point['Tags']}
        if tags.get('ManagedBy') != MANAGED_BY_LAMBDA or tags.get('PagerDutyIncidentID') != incident_id:
            return {'investigation_id': investigation_id, 'status': 'name_collision'}

        # A close can begin while EFS is provisioning. Refuse admission when
        # observed without deleting an access point the finalizer may need.
        require_durable_admission(admission_client, cluster_id, investigation_id)
        return {
            'access_point_id': access_point['AccessPointId'],
            'investigation_id': investigation_id,
        }
    except Exception as error:
        # Validation and AWS errors may contain the caller's payload.
        reason = error.operation_name if isinstance(error, ClientError) else type(error).__name__
        with suppress(Exception):
            logger.warning('PagerDuty investigation request failed (%s)', reason)
        raise RuntimeError('PagerDuty investigation request failed') from None
