"""Create a regional PagerDuty investigation without admitting an SRE session.

AWS IAM authorizes invocation. This function creates the EFS access point only;
the PagerDuty incident tag records what created it, not who may start or close a session.
An incident has one name. Reuse it only for the same PagerDuty incident;
if another investigation owns the name, leave it alone.
"""

import logging
import os
import re
from typing import Literal, TypedDict

import boto3
from botocore.exceptions import ClientError

from investigation_store import (
    MANAGED_BY_LAMBDA,
    create_investigation_access_point,
    find_existing_access_point,
    require_durable_admission,
)


logger = logging.getLogger(__name__)
IDENTIFIER = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')
# Leave room for the 'pd-' prefix in Boundary's 64-character identifier.
INCIDENT_ID = re.compile(r'[A-Z0-9]{1,61}')


class InvestigationCreated(TypedDict):
    access_point_id: str
    investigation_id: str


class NameCollision(TypedDict):
    investigation_id: str
    status: Literal['name_collision']


def lambda_handler(event: object, context: object) -> InvestigationCreated | NameCollision:
    try:
        if not isinstance(event, dict) or event.keys() != {'cluster_id', 'incident_id'}:
            raise ValueError('Invalid investigation request fields')
        cluster_id = event['cluster_id']
        incident_id = event['incident_id']
        if (not isinstance(cluster_id, str) or not IDENTIFIER.fullmatch(cluster_id)
                or not isinstance(incident_id, str) or not INCIDENT_ID.fullmatch(incident_id)):
            raise ValueError('Invalid cluster or incident identifier')

        investigation_id = f'pd-{incident_id}'
        if len(f'/{cluster_id}/{investigation_id}') > 100:
            raise ValueError('Investigation EFS path is too long')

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
    except ClientError as error:
        logger.warning('PagerDuty investigation AWS operation failed (%s)', error.operation_name)
        raise RuntimeError('PagerDuty investigation request failed') from None
    except Exception as error:
        logger.warning('PagerDuty investigation request failed (%s)', type(error).__name__)
        raise RuntimeError('PagerDuty investigation request failed') from None
