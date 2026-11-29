"""Read-only, exact-baseline verification. Never sign, publish or build an APK."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = "99ff0a27ca5477180da6d70e7387b91b0a9aa5b7"
TREE = "b9e540325163ab336c508577a7beb5856c1e1de6"
REPO = "Mikeyphw/BakaSU"
REPO_ID = "1476075728"
PROTECTED = ("kernel", "userspace", "uapi", "manager", "LICENSE", "ASSETS_LICENSE.md", "ASSETS_LICENSE.zh-CN.md", "js/index.js")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, timeout=30).strip()

def verify(root=ROOT, environ=None):
    env = os.environ if environ is None else environ
    policy = json.loads((root / "config/manager-foundation.json").read_text())
    require(policy["repository"] == REPO and str(policy["repository_id"]) == REPO_ID, "wrong policy identity")
    require(policy["upstream"] == "Baka-SU/BakaSU" and policy["source_commit"] == BASE and policy["source_tree"] == TREE, "wrong upstream baseline")
    require(policy["legacy_repository_id"] != policy["repository_id"], "legacy identity reused")
    require(policy["permissions"] == dict(sync=False, signing=False, publication=False, device=False), "unapproved production permission")
    require(policy["signer_certificate_sha256"] is None and policy["signer_authorization"] == "PENDING_EXTERNAL", "unverified signer")
    require(tuple(policy["protected_paths"]) == PROTECTED, "protected path policy mismatch")
    require(policy["upstream_application_id"] == "com.resukisu.resukisu" and policy["proposed_fork_application_id"] == "com.mikeyphw.bakasu", "manager package policy mismatch")
    require(policy["supported_abis"] == ["arm64-v8a", "armeabi-v7a", "riscv64", "x86_64"], "ABI policy mismatch")
    if env.get("GITHUB_ACTIONS") == "true":
        require(env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_REPOSITORY_ID") == REPO_ID, "wrong hosted repository identity")
    expected = "https://github.com/" + REPO + ".git"
    require(git(root, "remote", "get-url", "--all", "origin") in (expected, expected.removesuffix(".git")), "wrong fetch origin")
    require(git(root, "remote", "get-url", "--push", "--all", "origin") in (expected, expected.removesuffix(".git")), "wrong push origin")
    require(git(root, "rev-parse", BASE + "^{tree}") == TREE, "wrong exact base tree")
    require(not git(root, "diff", "--name-only", BASE, "--", *PROTECTED), "protected source changed")
    require(not git(root, "ls-files", "--others", "--exclude-standard", "--", *PROTECTED), "untracked protected source")
    require(subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", BASE, "HEAD"], timeout=30).returncode == 0, "wrong source ancestry")
    return {"repository": REPO, "repository_id": int(REPO_ID), "base_commit": BASE, "base_tree": TREE, "source_commit": git(root, "rev-parse", "HEAD"), "protected_source": "UNCHANGED", "signer": "PENDING_EXTERNAL"}

if __name__ == "__main__":
    try:
        print(json.dumps(verify(), sort_keys=True, allow_nan=False))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        print("FOUNDATION_REFUSED: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
