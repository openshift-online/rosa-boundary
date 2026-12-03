"""Export this account's Cost Explorer snapshots to CloudWatch EMF.

One collector per account. BillingRegion is the charged region, independent of
the AWS region hosting this function. No prices are inferred from token counts.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
import time

import boto3
from botocore.config import Config


def costs(client, start, end, granularity, account):
    """Read every page before returning; a partial result must not look complete."""
    kwargs = {
        'TimePeriod': {'Start': start.isoformat(), 'End': end.isoformat()},
        'Granularity': granularity,
        'Metrics': ['UnblendedCost'],
        'GroupBy': [{'Type': 'DIMENSION', 'Key': key} for key in ('REGION', 'SERVICE')],
        # A payer credential must never accidentally export other linked accounts.
        'Filter': {'Dimensions': {'Key': 'LINKED_ACCOUNT', 'Values': [account]}},
    }
    result = defaultdict(dict)
    seen = set()
    while True:
        response = client.get_cost_and_usage(**kwargs)
        for period in response['ResultsByTime']:
            bucket = result[period['TimePeriod']['Start']]
            for group in period['Groups']:
                region, service = group['Keys']
                metric = group['Metrics']['UnblendedCost']
                amount = Decimal(metric['Amount'])
                if metric['Unit'] != 'USD' or not amount.is_finite():
                    raise ValueError('Expected a finite USD cost')
                bucket[(region or 'global', service)] = amount
        token = response.get('NextPageToken')
        if not token:
            return result
        if token in seen:
            raise ValueError('Repeated Cost Explorer page token')
        seen.add(token)
        kwargs['NextPageToken'] = token


def emit(metrics, dimensions, **properties):
    """Publish snapshots, not counters; financial corrections can reduce values."""
    print(json.dumps({
        '_aws': {'Timestamp': time.time_ns() // 1_000_000, 'CloudWatchMetrics': [{
            'Namespace': 'ROSABoundary', 'Dimensions': [list(dimensions)],
            'Metrics': [{'Name': name, 'Unit': 'None'} for name in metrics],
        }]},
        **dimensions, **metrics, **properties,
    }), flush=True)


def collect(client, account, today):
    """Report MTD through yesterday and yesterday's cost, including zero resets.

    Reading the preceding month discovers inactive region/service identities so
    their old MTD values are reset instead of carried across a month boundary.
    """
    month = today.replace(day=1)
    yesterday = today - timedelta(days=1)
    previous_month = (month - timedelta(days=1)).replace(day=1)
    monthly = costs(client, previous_month, today, 'MONTHLY', account)
    daily = costs(client, yesterday, today, 'DAILY', account)
    current = monthly.get(month.isoformat(), {})
    previous = monthly.get(previous_month.isoformat(), {})
    latest_day = daily.get(yesterday.isoformat(), {})
    identities = current.keys() | previous.keys() | latest_day.keys()
    for region, service in sorted(identities):
        identity = (region, service)
        emit({
            'RegionalCostMonthToDateUSD': float(current.get(identity, 0)),
            'RegionalCostLastCompleteDayUSD': float(latest_day.get(identity, 0)),
        }, {'BillingRegion': region, 'Service': service},
            BillingMonth=month.isoformat(), CostDataThrough=today.isoformat(),
            event='regional_cost_snapshot')
    # Only advertise freshness after all queries and all snapshots succeeded.
    emit({'CostCollectionTimestampSeconds': time.time()}, {}, event='cost_collection_completed')
    return {'series': len(identities), 'through_exclusive': today.isoformat()}


def lambda_handler(event, context):
    account = os.environ['AWS_ACCOUNT_ID']
    client = boto3.client('ce', region_name='us-east-1', config=Config(
        connect_timeout=5, read_timeout=20, retries={'mode': 'standard', 'max_attempts': 3}))
    # Deliberately propagate failure to native Lambda Errors and retries.
    return collect(client, account, datetime.now(timezone.utc).date())
