#!/usr/bin/env python3
"""Prepare a context index without API calls or changing source repositories."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

from context_store import SCHEMA, canonical, digest, resolve_target
from run_api_eval import FILES, atomic_json, file_digest, load_and_select


def project_key(value):
    value = str(value).strip().rstrip("/").split("/")[-1]
    value = value[:-4] if value.lower().endswith(".git") else value
    return value.lower()


def repository_for(project, repo_root, mapping):
    value = mapping.get(str(project), mapping.get(project_key(project)))
    if isinstance(value, dict):
        value = value.get("path")
    if value:
        return Path(value).expanduser().resolve()
    name = project_key(project)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", name):
        return None
    for candidate in (repo_root / (name + ".git"), repo_root / name):
        if candidate.is_dir():
            return candidate.resolve()
    return None


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("inventory", "build"))
    p.add_argument("--clean-dir", type=Path, default=Path("/data2/hzy/mdzs/experiments/cleaned_20261003T112323Z_kx1r1_lj"))
    p.add_argument("--manifest", action="append", type=Path)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--repo-root", type=Path, default=Path("/data2/hzy/mdzs/source_repos"))
    p.add_argument("--repo-map", type=Path, help="JSON: project name -> local Git directory")
    p.add_argument("--overrides", type=Path, help="JSON: source SHA256 -> explicit revision/path, only after verifying provenance")
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args(argv)
    if args.limit < 1:
        p.error("--limit must be positive")
    if args.output.exists():
        p.error("Output exists; use a new filename to preserve experiment provenance")
    mapping = json.loads(args.repo_map.read_text()) if args.repo_map else {}
    overrides = json.loads(args.overrides.read_text()) if args.overrides else {}
    if not isinstance(mapping, dict) or not isinstance(overrides, dict):
        p.error("Mappings must be JSON objects")
    paths = args.manifest or [args.clean_dir / name for name in FILES]
    rows, manifests = [], []
    for path in paths:
        before = file_digest(path)
        chosen, available = load_and_select(path, args.limit, args.seed)
        if file_digest(path) != before:
            raise ValueError("Manifest changed during selection")
        rows.extend(chosen)
        manifests.append({"path": str(path.resolve()), "sha256": before, "available": available,
                          "selected": len(chosen), "source_hashes": [r["source_sha256"] for r in chosen]})
    if len({r["source_sha256"] for r in rows}) != len(rows):
        raise ValueError("Duplicate selected source across manifests")
    inventory = Counter(str(row.get("project", "")) for row in rows)
    repos = {project: str(repository_for(project, args.repo_root, mapping) or "") for project in inventory}
    if args.action == "inventory":
        report = {"samples": len(rows), "projects": [{"project": project, "selected": number,
                  "local_repository": repos[project] or None} for project, number in sorted(inventory.items())],
                  "manifests": manifests, "api_requests": 0}
    else:
        entries = {}
        for number, row in enumerate(rows, 1):
            repo = repository_for(row.get("project", ""), args.repo_root, mapping)
            entry = resolve_target(row, repo, overrides.get(row["source_sha256"]))
            entries[row["source_sha256"]] = entry
            print(f'[{number}/{len(rows)}] {row.get("project", "unknown")} {entry["status"]}', flush=True)
        report = {"schema": SCHEMA, "created_at": datetime.now(timezone.utc).isoformat(),
                  "manifests": manifests, "entries": entries,
                  "status_counts": dict(Counter(value["status"] for value in entries.values())),
                  "source_matching": "exact full-input lexical tokens; excludes whitespace/comments, preserves literals and operators",
                  "scope": "Only given commit/direct parents; multiple snapshots expose only equal requested fragments",
                  "api_requests": 0}
        report["integrity_sha256"] = digest(canonical(report))
    atomic_json(args.output, report)
    print(json.dumps({"output": str(args.output.resolve()), "samples": len(rows),
                      "projects": dict(inventory), "status_counts": report.get("status_counts"),
                      "api_requests": 0}, ensure_ascii=False, indent=2))
    if args.action == "build" and sum(report["status_counts"].get(k, 0) for k in ('ready', 'ready_consensus')) == 0:
        print("提示：没有样本获得可核查的仓库版本；该索引仅记录缺失，不能提供辅助函数。")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, ImportError) as exc:
        print("上下文准备停止：" + str(exc), file=sys.stderr)
        raise SystemExit(2)
