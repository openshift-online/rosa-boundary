"""Offline contracts built from the immutable documents emitted by the reaper."""
import hashlib
import io
import json
import os
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


class S3:
    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body, **kwargs):
        self.objects[Key] = bytes(Body)

    def get_object(self, Bucket, Key, VersionId=None):
        self.calls.append((Bucket, Key, VersionId))
        if VersionId is not None:
            return {'VersionId': self.version, 'Body': io.BytesIO(self.history)}
        if Key not in self.objects:
            raise ClientError({'Error': {'Code': 'NoSuchKey'}}, 'GetObject')
        raw = self.objects[Key]
        return {'ContentLength': len(raw), 'Body': io.BytesIO(raw)}

    def list_objects_v2(self, Bucket, Prefix, StartAfter='', MaxKeys=1000):
        keys = sorted(k for k in self.objects if k.startswith(Prefix) and k > StartAfter)
        return {'Contents': [{'Key': k} for k in keys[:MaxKeys]], 'IsTruncated': len(keys) > MaxKeys}


class VerifiedClose(unittest.TestCase):
    def setUp(self):
        self.env = self.enterContext(patch.dict(os.environ, dict(DEPLOYMENT='dev', AWS_REGION='us-east-1',
                                     AUDIT_BUCKET='audit', JOB_QUEUE_URL='queue', RUNTIME_ARN='arn',
                                     RUNTIME_QUALIFIER='pinned'), clear=True))
        self.s3 = S3()
        self.s3.calls = []
        self.s3.version = 'history-version'
        self.s3.history = b'secret customtoken\noc rollout undo deployment/private --token customtoken\n'
        token, seal, attempt = [f'00000000-0000-4000-8000-00000000000{i}' for i in range(3)]
        ap, cluster, inv = 'fsap-12345678', 'cluster', 'pd-P123'
        self.receipt_key = f'_boundary-close/{ap}/{seal}.json'
        self.status_key = f'_boundary-close/status/{cluster}/{inv}.json'
        self.request_key = f'_boundary-close/requests/{cluster}/{inv}/20261201T000000Z-{token}.json'
        self.prefix = f'_boundary-close/evidence/{ap}/attempts/{attempt}/'
        uri = 's3://audit/' + self.prefix
        scope = dict(cluster_id=cluster, investigation_id=inv, access_point_id=ap, request_token=token)
        sealed = dict(access_point_id=ap, request_token=token, seal=seal, attempt_id=attempt, schema_version=2)
        path = f'/{cluster}/{inv}'
        entries = [dict(key='unrelated.txt', length=2, sha256=digest(b'ls')),
                   dict(key='.bash_history', length=len(self.s3.history), sha256=digest(self.s3.history))]
        manifest = digest(encode(entries))
        destination = digest((uri+'workspace/').encode())
        source = dict(**sealed, kind='close_source_manifest', cluster_id=cluster, investigation_id=inv,
                      workspace_present=True, file_count=2, entries=entries, manifest_sha256=manifest)
        quiet = dict(state='idle', nonterminal_tasks=0, active_sessions=0)
        proof = dict(**sealed, kind='close_verification', assurance='observed-quiescence', deployment='dev',
                     mode='request', path=path, filesystem='fs-12345678', quiet_observation=quiet,
                     final_observation=quiet, source_sha256=digest(encode(source)), manifest_sha256=manifest,
                     destination_uri_sha256=destination, version_ids_in_manifest_order=['other-version', 'history-version'])
        self.receipt = dict(**sealed, assurance='observed-quiescence', status='verified', deployment='dev',
                            cluster_id=cluster, investigation_id=inv, cleanup_complete=True,
                            directory_retained=True, access_point_deleted=True, access_point_path=path,
                            file_system_id='fs-12345678', object_versions=2, workspace_uri_sha256=destination,
                            manifest_sha256=manifest, manifest_ref=uri+'source-manifest.json',
                            verification_ref=uri+'verification.json')
        status = dict(**scope, schema_version=1, kind='close_status', phase='finished', status='completed',
                      access_point_path=path, attempt_id=attempt, verification_sha256=digest(encode(proof)),
                      directory_retained=True, access_point_deleted=True, receipt_key=self.receipt_key)
        req = dict(**scope, kind='close_request', schema_version=1, deployment='dev', trigger='cli_close',
                   requested_at='2026-12-01T00:00:00+00:00', original_creator_origin='pagerduty',
                   original_creator_incident_id='P123')
        self.manifest, self.proof, self.status = source, proof, status
        for key, obj in [(self.receipt_key,self.receipt), (self.status_key,status), (self.request_key,req),
                         (self.prefix+'source-manifest.json',source), (self.prefix+'verification.json',proof)]:
            self.s3.objects[key] = encode(obj)
        self.job = dict(deployment='dev', region='us-east-1', accessPoint=ap, attempt=attempt, cluster=cluster,
                        investigationId=inv, receiptKey=self.receipt_key, incidentId='P123',
                        analysisId=digest(encode(['dev','us-east-1',ap,attempt])))


class Jobs(VerifiedClose):
    def test_verify_binds_the_job_to_current_protected_documents(self):
        import jobs
        prefix, files = jobs.verify(self.job, self.s3, 'audit')
        self.assertEqual(prefix, self.prefix)
        self.assertEqual(list(files), list(zip(self.manifest['entries'], ['other-version', 'history-version'])))
        for key in self.job:
            with self.subTest(field=key), self.assertRaises(ValueError):
                jobs.verify(dict(self.job, **{key: self.job[key]+'x'}), self.s3, 'audit')
        for key, field, value in [(self.receipt_key, 'cleanup_complete', False),
                                  (self.status_key, 'status', 'cleanup_incomplete'),
                                  (self.request_key, 'original_creator_origin', ''),
                                  (self.request_key, 'original_creator_incident_id', 'P999'),
                                  (self.prefix+'verification.json','seal','other'),
                                  (self.prefix+'source-manifest.json','entries',[])]:
            with self.subTest(key=key), patch.dict(self.s3.objects):
                self.s3.objects[key] = encode(dict(json.loads(self.s3.objects[key]), **{field:value}))
                with self.assertRaises(ValueError):
                    jobs.verify(self.job, self.s3, 'audit')

    def test_discovery_enqueues_before_checkpoint_and_repeats_sweeps(self):
        import discovery
        sqs = Mock()
        sqs.send_message.return_value = {'ResponseMetadata': {'HTTPStatusCode': 200}, 'MessageId': 'm'}
        with patch('boto3.client', side_effect=lambda name, **kw: {'s3':self.s3,'sqs':sqs}[name]):
            sqs.send_message.side_effect = RuntimeError('queue unavailable')
            with self.assertRaises(RuntimeError):
                discovery.handler({}, None)
            self.assertNotIn(discovery.CURSOR, self.s3.objects)
            sqs.send_message.side_effect = None
            discovery.handler({}, None)
            self.assertEqual(json.loads(sqs.send_message.call_args.kwargs['MessageBody']), self.job)
            # A missing report can mean the message is still queued or dead-lettered.
            discovery.handler({}, None)
            self.assertEqual(sqs.send_message.call_count, 2)
            # An existing report alone must also suppress dispatch after a lost marker write.
            marker = '_boundary-analysis/dispatched/' + self.job['analysisId'] + '.json'
            self.assertEqual(json.loads(self.s3.objects.pop(marker)), {'messageId': 'm'})
            self.s3.objects['_boundary-analysis/reports/'+self.job['analysisId']+'.json'] = encode(self.finished_report())
            discovery.handler({}, None)
            self.assertEqual(sqs.send_message.call_count, 2)
            self.assertNotIn(discovery.CURSOR, self.s3.objects)

    def test_discovery_checkpoints_only_completed_prefix_on_timeout_or_failure(self):
        import discovery
        sqs = Mock()
        ok = {'MessageId': 'm', 'ResponseMetadata': {'HTTPStatusCode': 200}}
        for name in ('a', 'b', 'c'):
            self.s3.objects[f'_boundary-close/status/{name}/pd-P123.json'] = b'{}'
        context = Mock()
        context.get_remaining_time_in_millis.side_effect = [60000, 50000, 1000]
        with patch('boto3.client', side_effect=lambda name, **kw: {'s3': self.s3, 'sqs': sqs}[name]), \
                patch('jobs.resolve', side_effect=lambda s3, bucket, cluster, inv: (dict(self.job, analysisId=cluster), None)), \
                patch.object(self.s3, 'put_object', wraps=self.s3.put_object) as put:
            sqs.send_message.return_value = ok
            self.assertEqual(discovery.handler({}, context)['sent'], 2)
            self.assertEqual(sum(c.kwargs['Key'] == discovery.CURSOR for c in put.call_args_list), 1)
            self.assertEqual(json.loads(self.s3.objects[discovery.CURSOR])['after'], '_boundary-close/status/b/pd-P123.json')
            sqs.send_message.side_effect = [ok, RuntimeError('queue unavailable')]
            with self.assertRaises(RuntimeError):
                discovery.handler({}, None)
            self.assertEqual(json.loads(self.s3.objects[discovery.CURSOR])['after'], '_boundary-close/status/c/pd-P123.json')
            del self.s3.objects[self.status_key]
            self.assertEqual(discovery.handler({}, None)['checked'], 0)
            self.assertEqual(json.loads(self.s3.objects[discovery.CURSOR]), {'after': ''})

    def test_discovery_skips_unprovenanced_closes_and_preserves_cursor_on_report_failure(self):
        import discovery
        sqs = Mock()
        with patch('boto3.client', side_effect=lambda name, **kw: {'s3':self.s3,'sqs':sqs}[name]):
            with patch('jobs.read_report', side_effect=PermissionError()), self.assertRaises(PermissionError):
                discovery.handler({}, None)
            self.assertNotIn(discovery.CURSOR, self.s3.objects)
            del self.s3.objects[self.request_key]
            discovery.handler({}, None)
            sqs.send_message.assert_not_called()

    def test_worker_requires_exact_runtime_confirmation(self):
        import worker
        agent = Mock()
        event = {'Records':[{'body':json.dumps(self.job)}]}
        context = Mock()
        context.get_remaining_time_in_millis.return_value = 95000
        def response(status, analysis=None, code=200):
            return {'ResponseMetadata':{'HTTPStatusCode':200}, 'statusCode':code, 'contentType':'application/json',
                    'response':io.BytesIO(encode({'analysisId':analysis or self.job['analysisId'],'status':status}))}
        expected, other = 'reported', 'recorded'
        with patch('boto3.client', side_effect=lambda name, **kw: {'s3':self.s3,'bedrock-agentcore':agent}[name]) as aws:
            for fail in [response(other),response(expected,analysis='other'),response(expected,code=202),
                         dict(response(expected), contentType='text/event-stream')]:
                agent.invoke_agent_runtime.return_value = fail
                with self.assertRaises(RuntimeError):
                    worker.handler(event,context)
            agent.invoke_agent_runtime.return_value = response(expected)
            worker.handler(event,context)
            self.assertEqual(json.loads(agent.invoke_agent_runtime.call_args.kwargs['payload']),self.job)
            self.assertEqual(agent.invoke_agent_runtime.call_args.kwargs['qualifier'],'pinned')
            self.assertLess(aws.call_args.kwargs['config'].read_timeout,95)

    def test_worker_rejects_bad_batches_and_deduplicates_without_runtime(self):
        import worker
        record = {'body':json.dumps(self.job)}
        with patch('boto3.client', return_value=self.s3) as aws:
            for records in [[],[record,record],[{'body':json.dumps(dict(self.job,region='wrong'))}]]:
                with self.assertRaises(ValueError):
                    worker.handler({'Records':records},None)
            aws.assert_not_called()
            self.s3.objects['_boundary-analysis/reports/'+self.job['analysisId']+'.json'] = encode(self.finished_report())
            worker.handler({'Records':[record]},None)
            self.assertEqual([x.args[0] for x in aws.call_args_list], ['s3'])

    def test_report_marker_must_identify_completed_job(self):
        import jobs
        key = '_boundary-analysis/reports/'+self.job['analysisId']+'.json'
        self.s3.objects[key] = encode(dict(self.finished_report(), analysisId='other'))
        with self.assertRaises(ValueError):
            jobs.read_report(self.s3, 'audit', self.job)

    def finished_report(self):
        return {'analysisId':self.job['analysisId'], 'investigationId':self.job['investigationId'],
                'pagerDutyRef':'https://api.pagerduty.com/incidents/P123', 'summary':'Resolved',
                'entries':[], 'evidenceRefs':[{'locator':'history','position':'1'}]}

    def test_report_lookup_requires_configured_bucket(self):
        import worker
        del os.environ['AUDIT_BUCKET']
        with patch('boto3.client') as aws, self.assertRaises(KeyError):
            worker.handler({'Records':[{'body':json.dumps(self.job)}]}, None)
        aws.assert_not_called()

    def test_missing_report_is_not_read_failure(self):
        import jobs
        self.assertIsNone(jobs.read_report(self.s3, 'audit', self.job))
        with patch.object(self.s3, 'list_objects_v2', side_effect=PermissionError()), self.assertRaises(PermissionError):
            jobs.read_report(self.s3, 'audit', self.job)

    def test_report_key_is_scoped_to_one_analysis(self):
        import jobs
        self.assertEqual(jobs.report_key(self.job), '_boundary-analysis/reports/'+self.job['analysisId']+'.json')
        with self.assertRaises(ValueError):
            jobs.report_key(dict(self.job, analysisId='../other'))

    def test_report_requires_incident_and_evidence(self):
        import jobs
        for change in [{'pagerDutyRef':'https://api.pagerduty.com/incidents/P999'}, {'evidenceRefs':[]}]:
            self.s3.objects[jobs.report_key(self.job)] = encode(dict(self.finished_report(), **change))
            with self.assertRaises(ValueError):
                jobs.read_report(self.s3, 'audit', self.job)

    def test_authority_cannot_be_rebased_to_another_bucket_or_unknown_close_trigger(self):
        import jobs
        with self.assertRaises(ValueError):
            jobs.verify(self.job, self.s3, 'elsewhere')
        req = json.loads(self.s3.objects[self.request_key])
        self.s3.objects[self.request_key] = encode(dict(req, trigger='other'))
        with self.assertRaises(ValueError):
            jobs.verify(self.job, self.s3, 'audit')

    def test_discovery_resumes_after_last_completed_status(self):
        import discovery
        sqs = Mock()
        sqs.send_message.return_value = {'MessageId':'m', 'ResponseMetadata':{'HTTPStatusCode':200}}
        first = '_boundary-close/status/a/pd-P123.json'
        self.s3.objects[first] = self.s3.objects[self.status_key]
        with patch('boto3.client', side_effect=lambda name, **kw: {'s3':self.s3,'sqs':sqs}[name]), \
                patch.object(discovery, 'PAGE_SIZE', 1):
            discovery.handler({},None)
            self.assertEqual(json.loads(self.s3.objects[discovery.CURSOR]), {'after':first})
            sqs.send_message.assert_not_called()
            discovery.handler({},None)
            self.assertEqual(json.loads(self.s3.objects[discovery.CURSOR]), {'after':''})
            sqs.send_message.assert_called_once()
