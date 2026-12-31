"""Resolve a job exclusively from regional reaper records; never follow a supplied URI."""
import hashlib
import json
import os
import re
from contextlib import closing
from datetime import datetime, timezone

from botocore.exceptions import ClientError

STATUS = '_boundary-close/status/'
CONTROL_LIMIT = 16 << 10
EVIDENCE_LIMIT = 8 << 20
SEGMENT = r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}'
AP = r'fsap-[0-9a-f]{8,32}'
UUID4 = r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
INCIDENT = r'[A-Z0-9]{1,61}'
FIELDS = {'deployment', 'region', 'cluster', 'investigationId', 'incidentId', 'accessPoint',
          'attempt', 'receiptKey', 'analysisId'}


class Ineligible(ValueError):
    """Invalid or missing authoritative evidence (not an infrastructure failure)."""


def require(condition):
    if not condition:
        raise Ineligible('ineligible close evidence')


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def fields(obj, **expected):
    require(isinstance(obj, dict) and all(type(obj.get(k)) is type(v) and obj[k] == v
                                          for k, v in expected.items()))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def region():
    return os.environ.get('AWS_REGION') or os.environ['AWS_DEFAULT_REGION']


def analysis_id(deployment, region_name, ap, attempt):
    return digest(canonical([deployment, region_name, ap, attempt]))


def validate(job):
    require(isinstance(job, dict) and set(job) == FIELDS)
    fields(job, deployment=os.environ['DEPLOYMENT'], region=region())
    for field, pattern in [('cluster', SEGMENT), ('investigationId', SEGMENT), ('accessPoint', AP),
                           ('attempt', UUID4), ('incidentId', INCIDENT)]:
        require(match(pattern, job[field]))
    require(job['investigationId'] == 'pd-' + job['incidentId'])
    require(match(rf"_boundary-close/{job['accessPoint']}/{UUID4}\.json", job['receiptKey']))
    require(job['analysisId'] == analysis_id(job['deployment'], job['region'], job['accessPoint'], job['attempt']))


def missing(error):
    return error.response['Error']['Code'] in ('404', 'NoSuchKey', 'NotFound')


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj
    try:
        obj = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError) as error:
        raise Ineligible('malformed document') from error
    require(isinstance(obj, dict))
    return obj


def document(s3, bucket, key, limit=CONTROL_LIMIT, sha=None):
    try:
        response = s3.get_object(Bucket=bucket, Key=key)
    except ClientError as error:
        if missing(error):
            raise Ineligible('close record absent') from error
        raise
    with closing(response['Body']) as stream:
        require(response['ContentLength'] <= limit)
        raw = stream.read(limit + 1)
    if len(raw) != response['ContentLength']:
        raise IOError('incomplete S3 read')
    if sha is not None:
        require(digest(raw) == sha)
    return decode(raw)


def request_record(s3, bucket, cluster, inv, token):
    prefix = f'_boundary-close/requests/{cluster}/{inv}/'
    pattern = re.compile(re.escape(prefix) + rf'(\d{{8}}T\d{{6}}Z)-{token}\.json')
    after = {}
    found = None
    while True:
        page = s3.list_objects_v2(Bucket=bucket, Prefix=prefix, **after)
        for entry in page.get('Contents', []):
            key = entry['Key']
            m = pattern.fullmatch(key)
            if m:
                require(found is None)
                found = document(s3, bucket, key)
                try:
                    moment = datetime.fromisoformat(found['requested_at'])
                    require(moment.tzinfo is not None and moment.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ') == m[1])
                except (KeyError, ValueError, TypeError) as error:
                    raise Ineligible('invalid request timestamp') from error
        if not page['IsTruncated']:
            break
        after = {'ContinuationToken': page['NextContinuationToken']}
    require(found is not None)
    return found


def resolve(s3, bucket, cluster, inv):
    require(bucket == os.environ['AUDIT_BUCKET'])
    require(match(SEGMENT, cluster) and match(SEGMENT, inv))
    status = document(s3, bucket, f'{STATUS}{cluster}/{inv}.json')
    path = f'/{cluster}/{inv}'
    fields(status, kind='close_status', schema_version=1, cluster_id=cluster, investigation_id=inv,
           access_point_path=path, phase='finished', status='completed', access_point_deleted=True)
    token, ap, attempt = (status.get(k) for k in ('request_token', 'access_point_id', 'attempt_id'))
    require(match(UUID4, token) and match(AP, ap) and match(UUID4, attempt))
    require(type(status.get('directory_retained')) is bool and match('[a-f0-9]{64}', status.get('verification_sha256')))
    deployment = os.environ['DEPLOYMENT']
    req = request_record(s3, bucket, cluster, inv, token)
    fields(req, kind='close_request', schema_version=1, request_token=token, access_point_id=ap,
           deployment=deployment, cluster_id=cluster, investigation_id=inv, original_creator_origin='pagerduty')
    require(req.get('trigger') in ('stale_reconciliation', 'auto_close', 'cli_close', 'session_exit_prompt'))
    incident = req.get('original_creator_incident_id')
    require(match(INCIDENT, incident) and inv == 'pd-' + incident and not req.get('original_creator_sub'))
    job = dict(deployment=deployment, region=region(), cluster=cluster, investigationId=inv,
               incidentId=incident, accessPoint=ap, attempt=attempt, receiptKey=status.get('receipt_key'),
               analysisId=analysis_id(deployment, region(), ap, attempt))
    validate(job)
    return job, verified_manifest(s3, bucket, job, req, status)


def verified_manifest(s3, bucket, job, req, status):
    cluster, inv = job['cluster'], job['investigationId']
    ap, attempt = job['accessPoint'], job['attempt']
    deployment, token = job['deployment'], status['request_token']
    path = status['access_point_path']
    receipt = document(s3, bucket, job['receiptKey'])
    prefix = f'_boundary-close/evidence/{ap}/attempts/{attempt}/'
    uri = f's3://{bucket}/{prefix}'
    destination = digest((uri + 'workspace/').encode())
    sealed = dict(schema_version=2, seal=job['receiptKey'].split('/')[-1][:-5], access_point_id=ap,
                  attempt_id=attempt, request_token=token)
    assurance = dict(deployment=deployment, assurance='observed-quiescence')
    fields(receipt, **sealed, **assurance, cluster_id=cluster, investigation_id=inv, access_point_path=path,
           cleanup_complete=True, access_point_deleted=True, directory_retained=status['directory_retained'],
           status='verified', manifest_ref=uri+'source-manifest.json', verification_ref=uri+'verification.json',
           workspace_uri_sha256=destination)
    require(match(r'fs-[0-9a-f]+', receipt.get('file_system_id')) and match('[a-f0-9]{64}', receipt.get('manifest_sha256')))
    proof = document(s3, bucket, prefix+'verification.json', EVIDENCE_LIMIT, status['verification_sha256'])
    fields(proof, **sealed, **assurance, kind='close_verification', filesystem=receipt['file_system_id'],
           path=path, destination_uri_sha256=destination, manifest_sha256=receipt['manifest_sha256'],
           mode='stale' if req.get('trigger') == 'stale_reconciliation' else 'request')
    for key in ('quiet_observation', 'final_observation'):
        fields(proof.get(key), state='idle', nonterminal_tasks=0, active_sessions=0)
    require(match('[a-f0-9]{64}', proof.get('source_sha256')))
    source = document(s3, bucket, prefix+'source-manifest.json', EVIDENCE_LIMIT, proof['source_sha256'])
    fields(source, **sealed, kind='close_source_manifest', cluster_id=cluster, investigation_id=inv,
           manifest_sha256=receipt['manifest_sha256'])
    entries, versions = source.get('entries'), proof.get('version_ids_in_manifest_order')
    require(isinstance(entries, list) and isinstance(versions, list) and len(entries) == len(versions))
    fields(source, file_count=len(entries))
    fields(receipt, object_versions=len(entries))
    require(type(source.get('workspace_present')) is bool and (not entries or source['workspace_present']))
    require(digest(canonical(entries)) == receipt['manifest_sha256'])
    seen = set()
    for entry, version in zip(entries, versions):
        require(isinstance(entry, dict) and set(entry) == {'key', 'length', 'sha256'})
        key = entry['key']
        require(isinstance(key, str) and key.isprintable() and '\\' not in key and key not in seen
                and not any(p in ('', '.', '..') for p in key.split('/')) and not key.startswith(('.kube/', '.config/ocm/')))
        require(type(entry['length']) is int and entry['length'] >= 0 and match('[0-9a-f]{64}', entry['sha256']))
        require(isinstance(version, str) and len(version) <= 1024 and version.strip().lower() not in ('', 'null'))
        seen.add(key)
    return prefix, zip(entries, versions)


def verify(job, s3, bucket):
    """Independently derive the eligible job from current protected records."""
    validate(job)
    current, manifest = resolve(s3, bucket, job['cluster'], job['investigationId'])
    require(current == job)
    return manifest


def object_exists(s3, bucket, key):
    # With prefix-conditioned ListBucket grants, an absent GET/HEAD can be a
    # 403 rather than a 404. List the exact key instead; never swallow denial.
    response = s3.list_objects_v2(Bucket=bucket, Prefix=key, MaxKeys=1)
    return any(obj['Key'] == key for obj in response.get('Contents', []))


REPORT_LIMIT = 1 << 20


def report_key(job):
    require(match(SEGMENT, job['analysisId']))
    return f"_boundary-analysis/reports/{job['analysisId']}.json"


def identity(job):
    return {'analysisId': job['analysisId'], 'investigationId': job['investigationId'],
            'pagerDutyRef': 'https://api.pagerduty.com/incidents/' + job['incidentId']}


def check_citations(refs):
    require(isinstance(refs, list) and 1 <= len(refs) <= 96)
    for ref in refs:
        require(isinstance(ref, dict) and set(ref) == {'locator', 'position'})
        require(all(isinstance(v, str) and v.strip() and len(v) <= 2048 for v in ref.values()))


def check_outcome(entry):
    outcomes = ('worked', 'failed', 'unknown') if entry['kind'] == 'actual_action' else ('not_applicable',)
    require(entry['outcome'] in outcomes)


def validate_report(job, report):
    # Discovery, worker and runtime must agree on what counts as a durable result.
    expected = identity(job)
    fields(report, **expected)
    require(set(report) == set(expected) | {'summary', 'entries', 'evidenceRefs'})
    require(isinstance(report['summary'], str) and report['summary'].strip())
    check_citations(report['evidenceRefs'])
    require(isinstance(report['entries'], list) and len(report['entries']) <= 40)
    for entry in report['entries']:
        require(isinstance(entry, dict) and set(entry) == {'kind', 'actor', 'description', 'outcome', 'evidenceRefs'})
        require(entry['kind'] in ('finding', 'suggested_action', 'actual_action'))
        require(entry['actor'] in ('ai', 'sre', 'unknown'))
        require(isinstance(entry['description'], str) and entry['description'].strip())
        check_outcome(entry)
        check_citations(entry['evidenceRefs'])


def read_report(s3, bucket, job):
    key = report_key(job)
    if not object_exists(s3, bucket, key):
        return None
    report = document(s3, bucket, key, REPORT_LIMIT)
    validate_report(job, report)
    return report
