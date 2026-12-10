"""Exercise the actual Powertools formatter and EMF serializer, not logging mocks."""
import importlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture
def obs(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / 'lambda/common'))
    monkeypatch.setenv('POWERTOOLS_SERVICE_NAME', 'boundary-telemetry-test')
    return importlib.import_module('boundary_observability')


def test_records_and_warm_invocations_are_isolated(obs, capfd):
    log = obs.get_logger('fallback')
    obs.bind_invocation(log, SimpleNamespace(aws_request_id='req-a'), cluster_id='outer')
    with pytest.raises(RuntimeError):
        with obs.scoped(log, cluster_id='inner', sqs_message_id='msg-a'):
            obs.append_context(log, incident_id='inc-a', body='secret', action={'secret': True})
            log.info('delivery')
            raise RuntimeError
    log.info('after record')
    obs.bind_invocation(log, None, investigation_id='invalid\nsecret', batch_size=1)
    log.info('next invocation')
    stdout, stderr = capfd.readouterr()
    assert not stdout and 'secret' not in stderr
    record, outer, next_invocation = map(json.loads, stderr.splitlines())
    assert record['service'] == 'boundary-telemetry-test'
    assert record['sqs_message_id'] == 'msg-a' and record['cluster_id'] == 'inner'
    assert outer['function_request_id'] == 'req-a' and outer['cluster_id'] == 'outer'
    assert {'incident_id', 'sqs_message_id'}.isdisjoint(outer)
    assert {'function_request_id', 'cluster_id', 'investigation_id'}.isdisjoint(next_invocation)
    assert next_invocation['batch_size'] == 1 and next_invocation['cold_start'] is False


def test_metrics_keep_queryable_scalar_shape_and_no_service_dimension(obs, capsys):
    obs.emit({'ECSCluster': 'dev', 'State': 'STOPPED'}, {'TaskLifecycleEvents': 1, 'TaskRuntimeSeconds': 2.5},
             {'OwnerUUID': 'actor'})
    obs.emit({'ECSCluster': None}, {'InvestigationCreations': 1})
    first, second = map(json.loads, capsys.readouterr().out.splitlines())
    definition, = first['_aws']['CloudWatchMetrics']
    assert definition['Namespace'] == 'ROSABoundary'
    assert definition['Dimensions'] == [['ECSCluster', 'State']]
    assert [(m['Name'], m['Unit']) for m in definition['Metrics']] == [
        ('TaskLifecycleEvents', 'Count'), ('TaskRuntimeSeconds', 'Seconds')]
    assert first['TaskLifecycleEvents'] == 1 and first['TaskRuntimeSeconds'] == 2.5
    assert first['OwnerUUID'] == 'actor' and second['ECSCluster'] == 'unknown'
    assert {'OwnerUUID', 'State', 'TaskLifecycleEvents', 'service'}.isdisjoint(second)


def test_oversized_observation_does_not_auto_flush_partial_documents(obs, capsys):
    with pytest.raises(ValueError):
        obs.build_document({'ECSCluster': 'dev'}, {f'Count{i}': 1 for i in range(100)})
    assert not capsys.readouterr().out


def test_emission_failure_does_not_log_the_exception_or_raise(obs, monkeypatch):
    monkeypatch.setattr(obs, 'print', Mock(side_effect=OSError('secret')), raising=False)
    logger = Mock()
    obs.emit({'ECSCluster': 'dev'}, {'TaskCreationRequests': 1}, logger=logger)
    logger.warning.assert_called_once_with('Telemetry could not be published')
    logger.warning.side_effect = RuntimeError('also failed')
    obs.emit({}, {}, logger=logger)
