"""Run metadata gates and optionally the isolated organizer harness from a fresh clone."""

import argparse
from pathlib import Path
import hashlib
import json
import re
import subprocess
import tempfile

from ownership_audit import audit, git
from room_evidence import load_room


def run(command, cwd, *, umask=-1):
    print("Running", subprocess.list2cmdline([str(item) for item in command]), flush=True)
    subprocess.run(command, cwd=cwd, check=True, umask=umask)


def quick(repo, manifest, harness, python, track):
    _, events, identities, duplicates, export_sha = load_room(repo / "room.json")
    if duplicates or export_sha != manifest["room_sha256"]:
        raise ValueError("Room export checksum mismatch or duplicate event IDs")
    human = {entry["id"] for entry in events if entry["messageType"] == "text" and identities.get(entry.get("senderId"), {}).get("kind") == "User"}
    if human != set(manifest["human_event_ids"]):
        raise ValueError("Unexpected human dispatch IDs")

    expected_paths = {"PROTOCOL.md", *(str(p.relative_to(repo)) for p in (repo / "mandates").glob("*.md"))}
    if expected_paths != set(manifest["mandate_hashes"]):
        raise ValueError("Mandatory protocol or mandate hashes are missing or unexpected")
    for name, digest in manifest["mandate_hashes"].items():
        if hashlib.sha256((repo / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Mismatch in mandate checksum: {name}")

    audit_result = audit(str(repo), manifest["baseline"], "HEAD", manifest["ownership"]["authors"], manifest["ownership"].get("operator_paths", []))
    if audit_result["violations"]:
        raise ValueError(f"Ownership audit found violations: {audit_result['violations']}")

    stages = sorted(manifest["stages"], key=lambda row: row["stage"])
    if not stages or [row["stage"] for row in stages] != list(range(1, len(stages) + 1)):
        raise ValueError("The manifest must identify every completed stage starting with stage 1")
    actual_folders = {p.name for p in repo.glob("stage-*") if p.is_dir()}
    if actual_folders != {f"stage-{row['stage']}" for row in stages}:
        raise ValueError("The committed stage folders do not match the manifest")
    for row in stages:
        stage = row["stage"]
        product = row["product_sha"]
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", product):
            raise ValueError(f"Stage {stage} requires a full product commit SHA")
        if git(str(repo), "rev-parse", f"{product}:stage-{stage}") != git(str(repo), "rev-parse", f"HEAD:stage-{stage}"):
            raise ValueError(f"Stage {stage} differs from the accepted product tree")
        print(f"Stage {stage} metadata matches {product}", flush=True)
    run([python, "-m", "harness", "check", repo, "--track", track], harness)
    return stages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--harness-python", required=True)
    parser.add_argument("--track", required=True)
    parser.add_argument("--out", type=Path, help="New output directory for the isolated reports")
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    if not args.quick and not args.out:
        parser.error("full verification requires --out")
    try:
        manifest = json.loads(args.manifest.read_text())
        harness = args.harness.resolve(strict=True)
        python = Path(args.harness_python).absolute()
        if git(str(harness), "rev-parse", "HEAD").strip() != manifest["harness_sha"]:
            raise ValueError("Organizer harness revision does not match the manifest")
        if git(str(harness), "diff", "--name-only", "HEAD", "--", "harness", "challenges", args.track).strip():
            raise ValueError("Organizer harness has modified tracked inputs")
        with tempfile.TemporaryDirectory(prefix="parallax-fresh-") as tmp:
            clone = Path(tmp) / "result"
            # Docker makes checked-out files available to the service's non-root user.
            # The parent temporary directory is private even with readable clone files.
            run(["git", "clone", "--no-local", "--", args.repo.resolve(strict=True), clone], tmp, umask=0o022)
            stages = quick(clone, manifest, harness, python, args.track)
            if args.quick:
                print("Metadata verification passed. Full startup and stage tests were not run.")
                return
            out = args.out.resolve()
            out.mkdir(parents=True, exist_ok=False)
            for row in stages:
                stage = row["stage"]
                report_dir = out / f"stage-{stage}"
                run([python, "-m", "harness", "run", "--track", args.track, "--repo", clone, "--stage", str(stage),
                     "--mode", "isolated", "--out", report_dir], harness)
                report = json.loads((report_dir / "report.json").read_text())
                if str(report.get("claimed_stage")) != str(stage):
                    raise ValueError(f"Stage {stage} did not claim its own stage in the shipped harness")
            print("Isolated startup and shipped checks passed for every claimed stage.")
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Verification blocked: {error}\n")


if __name__ == "__main__":
    main()
