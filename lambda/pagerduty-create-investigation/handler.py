"""Create a regional PagerDuty investigation without admitting an SRE session.

AWS IAM authorizes invocation. This function creates the EFS access point only;
the origin tags record what created it, not who may start or close a session.
The regional binding is written before EFS creation so a retry after a partial
failure uses the same name. Only the invocation that wrote a new base binding
may switch it to the fallback, and only after confirming a human won that name.
"""

import logging
import os
import re

import boto3
from botocore.exceptions import ClientError

from investigation_store import (
    HandoverFailedError,
    MANAGED_BY_LAMBDA,
    find_existing_access_point,
    provision_workspace,
    require_durable_admission,
)


logger = logging.getLogger(__name__)
IDENTIFIER = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')
# PagerDuty IDs are alphanumeric; an incident cannot itself end in '-auto'.
INCIDENT_ID = re.compile(r'[A-Z0-9]{1,61}')


def matches_origin(access_point, provenance):
    tags = {tag['Key']: tag['Value'] for tag in access_point['Tags']}
    return (tags.get('ManagedBy') == MANAGED_BY_LAMBDA
            and all(tags.get(key) == value for key, value in provenance.items()))


def bind_investigation(db, table, incident_id, cluster_id, choose):
    """Persist the chosen ID before creating an access point; report a new binding."""
    key = {'incident_id': {'S': incident_id}}

    def existing():
        return db.get_item(TableName=table, Key=key, ConsistentRead=True).get('Item')

    binding = existing()
    if binding is None:
        binding = {
            **key,
            'cluster_id': {'S': cluster_id},
            'investigation_id': {'S': choose()},
        }
        try:
            db.put_item(TableName=table, Item=binding,
                        ConditionExpression='attribute_not_exists(incident_id)')
        except ClientError as error:
            if error.response['Error']['Code'] != 'ConditionalCheckFailedException':
                raise
            # Another invocation owns first creation; use its binding without reselecting.
            binding = existing()
        else:
            return binding['investigation_id']['S'], True
    if not binding or binding['cluster_id']['S'] != cluster_id:
        raise ValueError('Incident binding does not match the cluster')
    return binding['investigation_id']['S'], False


def lambda_handler(event, context):
    try:
        if not isinstance(event, dict) or event.keys() != {'cluster_id', 'incident_id'}:
            raise ValueError('Invalid investigation request fields')
        cluster_id = event['cluster_id']
        incident_id = event['incident_id']
        if (not isinstance(cluster_id, str) or not IDENTIFIER.fullmatch(cluster_id)
                or not isinstance(incident_id, str) or not INCIDENT_ID.fullmatch(incident_id)):
            raise ValueError('Invalid cluster or incident identifier')

        base_id = f'pd-{incident_id}'
        # Both the human entrypoint and the EFS root path must accept this ID.
        candidates = tuple(
            name for name in (base_id, f'{base_id}-auto')
            if len(name) <= 64 and len(f'/{cluster_id}/{name}') <= 100
        )
        if not candidates:
            raise ValueError('Investigation EFS path is too long')

        filesystem_id = os.environ['EFS_FILESYSTEM_ID']
        admission_client = boto3.client('s3')
        efs = boto3.client('efs')

        provenance = {'WorkspaceOrigin': 'pagerduty', 'OriginIncidentID': incident_id}

        def choose():
            for candidate in candidates:
                try:
                    require_durable_admission(admission_client, cluster_id, candidate)
                    point = find_existing_access_point(efs, filesystem_id, cluster_id, candidate)
                except HandoverFailedError as error:
                    if error.status_code != 409:
                        raise
                    # Skip confirmed conflicts, not names whose availability we could not verify.
                    continue
                if point is None or matches_origin(point, provenance):
                    return candidate
            raise ValueError('No available investigation ID for incident')

        db = boto3.client('dynamodb')
        table = os.environ['INVESTIGATION_BINDINGS_TABLE']
        investigation_id, new_binding = bind_investigation(
            db, table, incident_id, cluster_id, choose)
        if investigation_id not in candidates:
            raise ValueError('Invalid bound investigation ID')

        def get_or_create(candidate):
            require_durable_admission(admission_client, cluster_id, candidate)
            point = find_existing_access_point(efs, filesystem_id, cluster_id, candidate)
            if point is None:
                # A close request can appear during the EFS lookup.
                require_durable_admission(admission_client, cluster_id, candidate)
                point = provision_workspace(efs, filesystem_id, cluster_id, candidate, provenance)
            return point

        access_point = get_or_create(investigation_id)
        fallback = f'{base_id}-auto'
        if (new_binding and investigation_id == base_id and fallback in candidates
                and not matches_origin(access_point, provenance)
                and any(tag['Key'] == 'oidc_sub' and tag['Value'] for tag in access_point['Tags'])):
            # Pin the fallback before touching its AP: retries must not return to the base.
            require_durable_admission(admission_client, cluster_id, investigation_id)
            db.put_item(
                TableName=table,
                Item={
                    'incident_id': {'S': incident_id},
                    'cluster_id': {'S': cluster_id},
                    'investigation_id': {'S': fallback},
                },
                ConditionExpression='cluster_id = :cluster AND investigation_id = :base',
                ExpressionAttributeValues={':cluster': {'S': cluster_id}, ':base': {'S': base_id}},
            )
            investigation_id = fallback
            access_point = get_or_create(investigation_id)

        if not matches_origin(access_point, provenance):
            raise ValueError('Investigation was not created by this PagerDuty incident')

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
