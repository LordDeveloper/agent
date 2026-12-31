import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('proxy_diagnostic', Path(__file__).parents[1] / 'tools' / 'diagnose_proxy_egress.py')
diagnostic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagnostic)


class DiagnosticTests(unittest.TestCase):
    def test_credentials_only_passed_in_stdin(self):
        proxy = {'host': '127.0.0.1', 'port': 1080, 'username': 'private-user', 'password': 'private-password'}
        with patch.object(diagnostic.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '200 0.01 0.02 0.03 0.04', '')) as run:
            result = diagnostic.sample(proxy)
        args, kwargs = run.call_args
        self.assertNotIn('private-user', repr(args))
        self.assertNotIn('private-password', repr(result))
        self.assertIn('private-password', kwargs['input'])
        self.assertEqual(result['total_ms'], 40)

    def test_rejects_config_line_injection(self):
        with self.assertRaises(ValueError):
            diagnostic.quote('secret\noutput = /tmp/file')

    def test_direct_ignores_environment_proxy(self):
        with patch.dict(diagnostic.os.environ, {'HTTPS_PROXY': 'http://secret', 'ALL_PROXY': 'socks5://secret'}):
            with patch.object(diagnostic.subprocess, 'run', return_value=subprocess.CompletedProcess([], 28, '000 0 0 0 8', 'secret')) as run:
                result = diagnostic.sample()
        self.assertFalse(result['ok'])
        self.assertEqual(run.call_args.kwargs['env'].get('HTTPS_PROXY'), None)
        self.assertIn('proxy = ""', run.call_args.kwargs['input'])
        self.assertNotIn('secret', repr(result))

    def test_summary_excludes_failed_samples(self):
        self.assertEqual(diagnostic.summarize([{'ok': True, 'total_ms': 100}, {'ok': False}]),
                         {'samples': 2, 'failed': 1, 'median_ms': 100, 'max_ms': 100})


if __name__ == '__main__':
    unittest.main()
