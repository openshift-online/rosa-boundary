"""Cost snapshots: pagination, account isolation, resets and failure visibility."""

from contextlib import redirect_stdout
from datetime import date
import io
import json
import unittest
from unittest.mock import Mock, patch

import handler


def period(start, amount='12.34', region='us-west-2', service='Amazon Bedrock', unit='USD'):
    return {'TimePeriod': {'Start': start}, 'Groups': [{
        'Keys': [region, service], 'Metrics': {'UnblendedCost': {'Amount': amount, 'Unit': unit}},
    }]}


class TestCostMetrics(unittest.TestCase):
    def setUp(self):
        self.client = Mock()

    def collect(self, today=date(2026, 12, 3)):
        output = io.StringIO()
        with redirect_stdout(output):
            result = handler.collect(self.client, '123456789012', today)
        return result, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_full_pagination_and_account_filter(self):
        self.client.get_cost_and_usage.side_effect = [
            {'ResultsByTime': [period('2026-11-01', '20')], 'NextPageToken': 'next'},
            {'ResultsByTime': [period('2026-12-01', '30')]},
            {'ResultsByTime': [period('2026-12-02', '3')]},
        ]
        result, events = self.collect()
        self.assertEqual(result['series'], 1)
        self.assertEqual(events[0]['RegionalCostMonthToDateUSD'], 30)
        self.assertEqual(events[0]['RegionalCostLastCompleteDayUSD'], 3)
        self.assertEqual(events[0]['BillingRegion'], 'us-west-2')
        self.assertEqual(events[0]['CostDataThrough'], '2026-12-03')
        self.assertIn('CostCollectionTimestampSeconds', events[-1])
        for call in self.client.get_cost_and_usage.call_args_list:
            self.assertEqual(call.kwargs['Filter'], {
                'Dimensions': {'Key': 'LINKED_ACCOUNT', 'Values': ['123456789012']}})
        self.assertEqual(self.client.get_cost_and_usage.call_args_list[1].kwargs['NextPageToken'], 'next')

    def test_month_boundary_and_inactive_services_are_reset(self):
        for today in (date(2026, 12, 1), date(2027, 1, 1)):
            with self.subTest(today=today):
                previous = (today.replace(day=1) - handler.timedelta(days=1)).replace(day=1)
                self.client.get_cost_and_usage.side_effect = [
                    {'ResultsByTime': [period(previous.isoformat(), '10', region='')]},
                    {'ResultsByTime': []},
                ]
                _, events = self.collect(today)
                self.assertEqual(events[0]['RegionalCostMonthToDateUSD'], 0)
                self.assertEqual(events[0]['RegionalCostLastCompleteDayUSD'], 0)
                self.assertEqual(events[0]['BillingRegion'], 'global')
                self.assertEqual(events[0]['BillingMonth'], today.isoformat())

    def test_billing_adjustments_can_be_negative(self):
        self.client.get_cost_and_usage.side_effect = [
            {'ResultsByTime': [period('2026-12-01', '-1.23')]}, {'ResultsByTime': []}]
        _, events = self.collect()
        self.assertEqual(events[0]['RegionalCostMonthToDateUSD'], -1.23)

    def test_partial_query_never_emits_success_or_partial_totals(self):
        self.client.get_cost_and_usage.side_effect = [
            {'ResultsByTime': [period('2026-12-01')], 'NextPageToken': 'next'},
            RuntimeError('Cost Explorer unavailable'),
        ]
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(RuntimeError):
            handler.collect(self.client, '123456789012', date(2026, 12, 3))
        self.assertEqual(output.getvalue(), '')

    def test_currency_and_nonfinite_values_are_rejected(self):
        for unit, amount in (('EUR', '1'), ('USD', 'NaN'), ('USD', 'Infinity')):
            self.client.get_cost_and_usage.side_effect = None
            self.client.get_cost_and_usage.return_value = {
                'ResultsByTime': [period('2026-12-01', amount, unit=unit)]}
            with self.subTest(unit=unit, amount=amount), self.assertRaises(ValueError):
                self.collect()

    def test_repeated_pagination_token_fails(self):
        self.client.get_cost_and_usage.return_value = {'ResultsByTime': [], 'NextPageToken': 'same'}
        with self.assertRaises(ValueError):
            self.collect()

    def test_lambda_errors_propagate(self):
        with patch.dict('os.environ', {'AWS_ACCOUNT_ID': '123456789012'}), \
                patch.object(handler.boto3, 'client', return_value=self.client), \
                patch.object(handler, 'collect', side_effect=RuntimeError('unavailable')):
            with self.assertRaises(RuntimeError):
                handler.lambda_handler({}, None)
