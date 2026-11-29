import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("foundation", ROOT / "scripts/manager_foundation/check.py")
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)

class FoundationTests(unittest.TestCase):
    def test_real_baseline(self):
        self.assertEqual(f.verify()["protected_source"], "UNCHANGED")
    def test_hosted_identity(self):
        good = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": f.REPO, "GITHUB_REPOSITORY_ID": f.REPO_ID}
        self.assertEqual(f.verify(environ=good)["repository_id"], 1476075728)
        with self.assertRaisesRegex(ValueError, "wrong hosted repository identity"):
            f.verify(environ={**good, "GITHUB_REPOSITORY_ID": "1475627015"})
    def test_wrong_origin_and_protected_changes(self):
        real = f.git
        for args, value in [(('remote','get-url','--all','origin'), 'https://github.com/Mikeyphw/BakaSU-Legacy.git'), (('remote','get-url','--push','--all','origin'), 'https://github.com/attacker/BakaSU.git'), (('diff','--name-only',f.BASE,'--',*f.PROTECTED), 'manager/app/changed.kt'), (('ls-files','--others','--exclude-standard','--',*f.PROTECTED), 'kernel/foreign.c')]:
            with self.subTest(args=args), patch.object(f, 'git', side_effect=lambda root, *a: value if a == args else real(root,*a)):
                with self.assertRaises(ValueError):
                    f.verify(environ={})
    def test_production_routes_deferred(self):
        p = json.loads((ROOT/'config/manager-foundation.json').read_text())
        self.assertFalse(any(p['permissions'].values()))
        self.assertIsNone(p['signer_certificate_sha256'])
        self.assertFalse((ROOT/'.github/workflows/manager-pipeline.yml').exists())
        self.assertEqual((ROOT/'.github/workflows/release.yml').read_text().count("if: github.repository == 'Baka-SU/BakaSU'"), 2)
        self.assertEqual((ROOT/'.github/workflows/build-manager.yml').read_text().count("if: github.repository == 'Baka-SU/BakaSU' && github.event_name"), 2)
