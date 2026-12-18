"""Audit Git author/path ownership after a named factory baseline."""

import argparse
import json
import re
import subprocess


ROLE_ROOTS = {
    "foreman": ("ledger/", "plan/", "reports/"),
    "builder": (),
    "verifier": ("verify/",),
    "breaker": ("breaker/",),
    "customer": ("customer/",),
}


def git(repo, *args):
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True)
    return result.stdout.decode("utf-8", "surrogateescape")


def allowed(role, path, operator_paths):
    if role == "operator":
        return not re.match(r"^stage-\d+(?:/|$)", path) and (
            path in operator_paths or any(path.startswith(prefix) for prefix in operator_paths if prefix.endswith("/"))
        )
    if role == "builder":
        return bool(re.match(r"^stage-[1-9][0-9]*/", path))
    if role == "foreman" and path == "plan.md":
        return True
    own_verdict = role in ("verifier", "breaker", "customer") and re.fullmatch(
        rf"verdicts/[0-9a-f]{{40,64}}-{role}\.md", path
    )
    return bool(own_verdict or path.startswith(ROLE_ROOTS.get(role, ())))


def audit(repo, baseline, revision, roles, operator_paths):
    git(repo, "merge-base", "--is-ancestor", baseline, revision)
    violations, checked = [], 0
    for commit in git(repo, "rev-list", f"{baseline}..{revision}").splitlines():
        author = git(repo, "show", "-s", "--format=%ae", commit).strip()
        role = roles.get(author)
        checked += 1
        if role not in (*ROLE_ROOTS, "operator"):
            violations.append({"commit": commit, "author": author, "reason": "unmapped author"})
            continue
        paths = git(repo, "diff-tree", "-c", "-r", "--root", "--no-commit-id", "--no-renames", "--name-only", "-z", commit)
        for path in filter(None, paths.split("\0")):
            if not allowed(role, path, operator_paths):
                violations.append({"commit": commit, "author": author, "role": role, "path": path})
    return {"commits_checked": checked, "violations": violations,
            "identity_limit": "Git author addresses are attribution records, not authenticated proof of who acted."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("baseline")
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--policy", required=True, help="JSON with authors (email to seat role) and optional operator_paths")
    args = parser.parse_args()
    try:
        with open(args.policy, encoding="utf-8") as handle:
            policy = json.load(handle)
        result = audit(args.repo, args.baseline, args.revision, policy["authors"], policy.get("operator_paths", []))
        print(json.dumps(result, indent=2))
        return int(bool(result["violations"]))
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Ownership evidence error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
