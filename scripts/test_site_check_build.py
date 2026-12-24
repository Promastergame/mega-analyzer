import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from build_web_site import build
from generated_output import publish_generated, validate_output
from stage_site_check_backend import stage


class GeneratedOutputTests(unittest.TestCase):
    def test_repeated_backend_stage_removes_deleted_functions_and_preserves_user_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            source, output = root / 'source', root / 'output'
            (source / 'functions/lib').mkdir(parents=True)
            (source / 'functions/old.mjs').write_text('old')
            (source / 'functions/lib/old.mjs').write_text('old library')
            for name in ('package.json', 'package-lock.json'):
                (source / name).write_text('{}')
            stage(output, source)
            (output / 'user.txt').write_text('keep')
            (output / '.git').mkdir()
            (output / '.git/config').write_text('history')
            (source / 'functions/old.mjs').unlink()
            (source / 'functions/lib/old.mjs').unlink()
            (source / 'functions/new.mjs').write_text('new')
            stage(output, source)
            self.assertFalse((output / 'netlify/functions/old.mjs').exists())
            self.assertFalse((output / 'netlify/functions/lib/old.mjs').exists())
            self.assertTrue((output / 'netlify/functions/new.mjs').exists())
            self.assertEqual((output / 'user.txt').read_text(), 'keep')
            self.assertEqual((output / '.git/config').read_text(), 'history')
            self.assertIn('functions_sha256', json.loads((output / 'backend-info.json').read_text()))

    def test_rebuild_replaces_assets_and_reads_prebuilt_before_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder).resolve() / 'output'
            (output / 'static').mkdir(parents=True)
            (output / 'static/old.js').write_text('old')
            prebuilt = output / 'static/analyzer.wasm'
            prebuilt.write_bytes(b'previous wasm')
            (output / 'build-info.json').write_text('{}')
            (output / 'user.txt').write_text('keep')
            def compile_fixture(staging, wasm, ide):
                self.assertEqual(wasm.read_bytes(), b'previous wasm')
                (staging / 'static').mkdir()
                (staging / 'static/new.js').write_text('new')
                (staging / 'netlify/functions').mkdir(parents=True)
                (staging / 'build-info.json').write_text('{}')
            with patch('build_web_site.build_staged', side_effect=compile_fixture):
                build(output, prebuilt)
            self.assertFalse((output / 'static/old.js').exists())
            self.assertTrue((output / 'static/new.js').exists())
            self.assertEqual((output / 'user.txt').read_text(), 'keep')

    def test_failed_build_keeps_existing_output(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder).resolve() / 'output'
            output.mkdir()
            (output / 'index.html').write_text('working site')
            with patch('build_web_site.build_staged', side_effect=RuntimeError('compile failed')):
                with self.assertRaises(RuntimeError):
                    build(output)
            self.assertEqual((output / 'index.html').read_text(), 'working site')
            self.assertEqual(list(output.parent.iterdir()), [output])

    def test_refuses_repository_parent_and_unrecognized_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            with self.assertRaises(ValueError):
                validate_output(root, root / 'source')
            with self.assertRaises(ValueError):
                validate_output(root / 'source', root / 'source')
            staging, output = root / 'staging', root / 'output'
            staging.mkdir()
            (output / 'static').mkdir(parents=True)
            (output / 'static/user.txt').write_text('keep')
            with self.assertRaises(ValueError):
                publish_generated(staging, output, ('static',), 'build-info.json')
            self.assertEqual((output / 'static/user.txt').read_text(), 'keep')

    def test_symlink_cannot_redirect_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            outside, output, staging = root / 'outside', root / 'output', root / 'staging'
            outside.mkdir(); output.mkdir(); staging.mkdir()
            (outside / 'user.txt').write_text('keep')
            (output / 'build-info.json').write_text('{}')
            try:
                (output / 'static').symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest('directory symlinks are unavailable')
            with self.assertRaises(ValueError):
                publish_generated(staging, output, ('static',), 'build-info.json')
            self.assertEqual((outside / 'user.txt').read_text(), 'keep')


if __name__ == '__main__':
    unittest.main()
