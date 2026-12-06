import contextlib
import io
from pathlib import Path
import runpy
import unittest
from unittest import mock


class TerminalResultsTest(unittest.TestCase):
    def setUp(self):
        self.functions = runpy.run_path(str(Path(__file__).with_name('reality-neighbor-scan.py')))
        self.passed = [
            {'domain': 'good.example.com', 'ip': '192.0.2.1', 'median_ms': 5},
            {'domain': 'partial.example.com', 'ip': '192.0.2.2', 'median_ms': 6},
            {'domain': 'unmeasured.example.com', 'ip': '192.0.2.3', 'median_ms': 7},
        ]

    def display(self, probes, requested=True):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.functions['print_final_results'](self.passed, probes, requested)
        return output.getvalue()

    def test_only_three_of_three_domains_in_final_list(self):
        output = self.display([
            {'domain': 'good.example.com', 'status': 'ok', 'ok': 3, 'total': 3, 'median_ms': 300},
            {'domain': 'partial.example.com', 'status': 'partial', 'ok': 2, 'total': 3},
        ])
        self.assertIn('https://good.example.com/', output)
        self.assertNotIn('https://partial.example.com/', output)
        self.assertNotIn('https://unmeasured.example.com/', output)
        self.assertIn('300', output)
        self.assertIn('关闭代理', output)
        self.assertIn('黑灰产', output)

    def test_no_success_does_not_promote_vps_only_candidate(self):
        output = self.display([])
        self.assertIn('没有国内三网复测全部通过', output)
        self.assertNotIn('https://good.example.com/', output)

    def test_skipped_probe_is_explicit(self):
        output = self.display([], requested=False)
        self.assertIn('未进行国内复测', output)
        self.assertIn('https://good.example.com/', output)
        self.assertIn('国内握手(ms)', output)
        self.assertIn('未测', output)

    def test_latency_table_aligns_chinese_headers_and_long_domains(self):
        self.passed[0]['domain'] = 'a-very-long-subdomain.for-terminal-layout.example.com'
        output = self.display([
            {'domain': self.passed[0]['domain'], 'status': 'ok', 'ok': 3,
             'total': 3, 'median_ms': 380},
        ])
        self.assertIn('VPS握手(ms)', output)
        self.assertIn('国内握手(ms)', output)
        self.assertIn('3/3', output)
        self.assertIn('192.0.2.1', output)
        lines = output.splitlines()
        header = next(line for line in lines if line.startswith('序号'))
        row = next(line for line in lines if 'https://' in line)
        import unicodedata
        def position(line, value):
            return sum(2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1
                       for char in line[:line.index(value)])
        self.assertEqual(position(header, 'IPv4'), position(row, '192.0.2.1'))
        self.assertEqual(position(header, 'VPS握手(ms)'), position(row, '5'))
        self.assertEqual(position(header, '国内握手(ms)'), position(row, '380'))

    def test_bad_environment_hands_off_to_confirmation_launcher(self):
        function = self.functions['ensure_environment']
        values = function.__globals__
        with mock.patch.object(values['shutil'], 'which', return_value='/mock/tool'), \
                mock.patch.dict(values, {'run': lambda *args: mock.Mock(stdout='', stderr='-groups', returncode=0)}), \
                mock.patch.object(values['os'], 'execv', side_effect=RuntimeError('handoff')) as execute:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, 'handoff'):
                    function()
            self.assertEqual(execute.call_args.args[0], '/bin/bash')
            self.assertTrue(execute.call_args.args[1][1].endswith('reality-neighbor-scan.sh'))


if __name__ == '__main__':
    unittest.main()
