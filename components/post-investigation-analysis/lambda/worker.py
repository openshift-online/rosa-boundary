"""One SQS record per invocation. Any unconfirmed result fails the whole record."""
import os
import uuid
from contextlib import closing

import boto3
from botocore.config import Config

import jobs


MAX_RUNTIME_SECONDS = 570
REPLY_LIMIT = 4096


def handler(event, context):
    records = event.get('Records')
    if not isinstance(records, list) or len(records) != 1:
        raise ValueError('expected exactly one SQS record')
    body = records[0].get('body')
    if not isinstance(body, str) or len(body) > jobs.CONTROL_LIMIT:
        raise ValueError('invalid job envelope')
    job = jobs.decode(body)
    jobs.validate(job)
    bucket = os.environ['AUDIT_BUCKET']
    config = Config(connect_timeout=3, read_timeout=8, retries={'total_max_attempts': 2})
    s3 = boto3.client('s3', config=config)
    if jobs.read_report(s3, bucket, job) is not None:
        return

    # Leave time for connect, reading the small confirmation and Lambda teardown.
    seconds = MAX_RUNTIME_SECONDS
    if context is not None:
        seconds = min(seconds, context.get_remaining_time_in_millis() // 1000 - 15)
    if seconds < 1:
        raise RuntimeError('insufficient runtime budget')
    agent = boto3.client('bedrock-agentcore', config=Config(connect_timeout=3, read_timeout=seconds,
                                                            retries={'total_max_attempts': 1}))
    session = str(uuid.uuid4())
    expected = {'analysisId': job['analysisId'], 'status': 'reported'}
    try:
        result = agent.invoke_agent_runtime(agentRuntimeArn=os.environ['RUNTIME_ARN'], qualifier=os.environ['RUNTIME_QUALIFIER'],
                                           runtimeSessionId=session, contentType='application/json', accept='application/json',
                                           payload=jobs.canonical(job))
        with closing(result['response']) as stream:
            if (result['statusCode'] != 200 or result['ResponseMetadata']['HTTPStatusCode'] != 200 or
                    result.get('runtimeSessionId', session) != session or
                    result['contentType'].split(';')[0].lower().strip() != 'application/json'):
                raise ValueError('invalid runtime response')
            data = stream.read(REPLY_LIMIT + 1)
        if len(data) > REPLY_LIMIT or jobs.decode(data) != expected:
            raise ValueError('unconfirmed outcome')
    except Exception:
        # Do not let SDK/runtime error bodies containing evidence reach Lambda logs.
        raise RuntimeError('runtime did not confirm completion') from None
