"""Process one bounded status page, checkpointing only after successful dispatch."""
import os
import re

import boto3
from botocore.config import Config

import jobs

CURSOR = '_boundary-analysis/cursor.json'
PAGE_SIZE = 32


def handler(event, context):
    config = Config(connect_timeout=3, read_timeout=8, retries={'total_max_attempts': 2})
    s3 = boto3.client('s3', config=config)
    sqs = boto3.client('sqs', config=config)
    bucket, queue = os.environ['AUDIT_BUCKET'], os.environ['JOB_QUEUE_URL']
    after = ''
    if jobs.object_exists(s3, bucket, CURSOR):
        after = jobs.document(s3, bucket, CURSOR)['after']
        if not isinstance(after, str) or (after and not after.startswith(jobs.STATUS)):
            raise ValueError('invalid discovery cursor')
    options = {'StartAfter': after} if after else {}
    page = s3.list_objects_v2(Bucket=bucket, Prefix=jobs.STATUS, MaxKeys=PAGE_SIZE, **options)
    checked = sent = skipped = 0
    objects = page.get('Contents', [])
    cursor = after
    try:
        for entry in objects:
            if context is not None and context.get_remaining_time_in_millis() < 30000:
                break
            key = entry['Key']
            match = re.fullmatch(re.escape(jobs.STATUS) + rf'({jobs.SEGMENT})/({jobs.SEGMENT})\.json', key)
            if match:
                try:
                    job, _ = jobs.resolve(s3, bucket, *match.groups())
                except jobs.Ineligible:
                    skipped += 1
                else:
                    marker = f"_boundary-analysis/dispatched/{job['analysisId']}.json"
                    if not jobs.object_exists(s3, bucket, marker) and jobs.read_report(s3, bucket, job) is None:
                        response = sqs.send_message(QueueUrl=queue, MessageBody=jobs.canonical(job).decode())
                        if not response.get('MessageId') or response['ResponseMetadata']['HTTPStatusCode'] != 200:
                            raise RuntimeError('queue did not confirm dispatch')
                        # Record only confirmed sends. A crash in between can duplicate, not lose, a job.
                        s3.put_object(Bucket=bucket, Key=marker, Body=jobs.canonical({'messageId': response['MessageId']}),
                                      IfNoneMatch='*')
                        sent += 1
            checked += 1
            cursor = key
        else:
            if not page['IsTruncated']:
                cursor = ''
    finally:
        # Save only confirmed progress, even if the next dispatch failed.
        if cursor != after:
            s3.put_object(Bucket=bucket, Key=CURSOR, Body=jobs.canonical({'after': cursor}))
    return {'checked': checked, 'sent': sent, 'skipped': skipped}
