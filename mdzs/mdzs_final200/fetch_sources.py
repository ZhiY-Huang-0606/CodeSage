#!/usr/bin/env python3
"""Explicitly download selected public source snapshots; no model API calls.

Only tool-created bare repos may be updated. Existing user repos stay read-only.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from context_store import HEX, git
from prepare_context import project_key
from run_api_eval import FILES, load_and_select

PUBLIC = {"qemu": "https://github.com/qemu/qemu.git",
          "ffmpeg": "https://github.com/FFmpeg/FFmpeg.git"}


def available(repo, revision):
    try:
        headers = git(repo, "cat-file", "commit", revision).split(b"\n\n", 1)[0]
        parents = [line.split()[1].decode() for line in headers.splitlines() if line.startswith(b"parent ")]
        for value in [revision] + parents:
            git(repo, "cat-file", "-e", value + "^{tree}")
        return True
    except (ValueError, OSError, subprocess.SubprocessError):
        return False


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--clean-dir", type=Path, default=Path("/data2/hzy/mdzs/experiments/cleaned_20261003T112323Z_kx1r1_lj"))
    p.add_argument("--manifest", action="append", type=Path)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--repo-root", type=Path, default=Path("/data2/hzy/mdzs/source_repos"))
    args = p.parse_args(argv)
    if args.limit < 1:
        p.error("--limit must be positive")
    groups, skipped = defaultdict(set), defaultdict(int)
    for path in args.manifest or [args.clean_dir / name for name in FILES]:
        rows, _ = load_and_select(path, args.limit, args.seed)
        for row in rows:
            name, revision = project_key(row.get("project", "")), row.get("commit_id", "")
            if name not in PUBLIC or not isinstance(revision, str) or not HEX.fullmatch(revision):
                skipped[name or "missing_project"] += 1
                continue
            groups[name].add(revision.lower())
    args.repo_root.mkdir(parents=True, exist_ok=True)
    failures, downloaded = [], 0
    for name, revisions in sorted(groups.items()):
        repo = args.repo_root / (name + ".git")
        marker = repo / "mdzs_fetch_owned_v2"
        if not repo.exists():
            subprocess.run(["git", "init", "--bare", str(repo)], check=True, capture_output=True)
            marker.write_text("Created by mdzs_api_audit_v2/fetch_sources.py\n")
        for number, revision in enumerate(sorted(revisions), 1):
            if available(repo, revision):
                print(f"{name} [{number}/{len(revisions)}] cached {revision}", flush=True)
                continue
            if not marker.is_file():
                failures.append({"project": name, "revision": revision, "reason": "Existing repository is not tool-owned; fetch the missing commit manually"})
                continue
            print(f"{name} [{number}/{len(revisions)}] fetch commit and parents {revision}", flush=True)
            env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
            try:
                subprocess.run(["git", "-C", str(repo), "-c", "protocol.allow=never", "-c",
                    "protocol.https.allow=always", "fetch", "--no-tags", "--depth=2", PUBLIC[name], revision],
                    env=env, check=True, timeout=300)
                full = git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
                git(repo, "update-ref", "refs/mdzs/" + full, full)
                if not available(repo, full):
                    raise ValueError("Commit or direct-parent tree still missing")
                downloaded += 1
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                failures.append({"project": name, "revision": revision, "reason": str(exc)[:300]})
    print(json.dumps({"downloaded_revisions": downloaded, "unmapped_samples": dict(skipped),
                      "failures": failures, "api_requests": 0}, ensure_ascii=False, indent=2))
    return 2 if failures else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("源码下载停止：" + str(exc), file=sys.stderr)
        raise SystemExit(2)
