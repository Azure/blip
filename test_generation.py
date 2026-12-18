"""Exercise both generation commands in a disposable source tree."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent


class Generation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        shutil.copy(ROOT / 'generated.py', self.root)

    def check_drift(self, generate, check, stale, missing):
        def snapshot():
            return {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

        missing.with_name('manual' + missing.suffix).write_text('handwritten\n')
        clean = snapshot()
        orphan = missing.with_name('old' + missing.suffix)
        missing.rename(orphan)
        stale.write_bytes(stale.read_bytes() + b'\n')
        dirty = snapshot()
        result = subprocess.run(check, cwd=self.root, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        for reason, path in [('stale', stale), ('missing', missing), ('orphan', orphan)]:
            self.assertRegex(result.stderr, f'{reason}: .*{path.name}')
        self.assertEqual(snapshot(), dirty)
        subprocess.run(generate, cwd=self.root, check=True)
        subprocess.run(check, cwd=self.root, check=True)
        self.assertEqual(snapshot(), clean)

    def test_controllers(self):
        for name in ['rust.mk', 'controllers.mk', 'generate-controllers.py']:
            shutil.copy(ROOT / name, self.root)
        project = self.root / 'mortise'
        src = project / 'controllers'
        src.mkdir(parents=True)
        shutil.copy(ROOT / 'mortise/Makefile', project)
        for name in ['replicas', 'local']:
            (src / f'{name}.yaml.in').write_text('spec:\n  script: |\n')
        (src / 'local.lua').write_text('return 1\n')
        (src / 'z.lua').write_text('local x = 1\n\norder = x\n')
        (src / 'a.lua').write_text('assert(x == nil)\nlocal y = 2\norder = order + y\n')
        (src / 'replicas.lua').write_text('assert(y == nil and order == 3)\n')
        make = ['make', '-s', '-C', 'mortise', 'libs_replicas=controllers/z.lua controllers/a.lua']
        generate = [*make, 'controllers']
        subprocess.run(generate, cwd=self.root, check=True)
        prod = project / 'deploy/replicas.yaml'
        script = yaml.safe_load(prod.read_bytes())['spec']['script']
        self.assertIn('local x = 1\n\norder = x', script)
        subprocess.run(['lua5.4', '-'], input=script, text=True, check=True)
        self.check_drift(generate, [*make, 'check-controllers'], prod, project / 'deploy/smoke/local.yaml')

    def test_docs_from_template_without_bundle(self):
        shutil.copy(ROOT / 'generate-api-docs.py', self.root)
        template = Path('blip/controllers/fabric.yaml.in')
        (self.root / template.parent).mkdir(parents=True)
        shutil.copy(ROOT / template, self.root / template)
        generate = [sys.executable, '-B', 'generate-api-docs.py']
        subprocess.run(generate, cwd=self.root, check=True)
        out = self.root / 'docs/api'
        page = out / 'compute.tenon.io/v1alpha1/BlipNodeNetwork.md'
        self.assertIn(str(template), page.read_text())
        deploy = self.root / 'blip/deploy'
        deploy.mkdir()
        (deploy / 'fabric.yaml').write_text('kind: TenonResourceDefinition\nspec: [invalid')
        self.check_drift(generate, [*generate, '--check'], out / 'README.md', page)
