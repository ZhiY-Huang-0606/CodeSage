#!/usr/bin/env python3
"""Resume final200 stages with frozen selection, guide and retry budgets."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from api_core import METHOD


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--action", choices=("resume", "retry"), required=True)
    args = parser.parse_args()
    config = json.loads((args.output / "run.json").read_text())["config"]
    if config["method"] != METHOD:
        parser.error("This is not a final200 run; preserve earlier results as baselines")
    controls = config["controls"]
    command = [sys.executable, "-u", str(Path(__file__).with_name("run_api_eval.py")),
               "--project", str(args.project.resolve()), "--output", str(args.output.resolve()),
               "--resume", "--model", config["model"], "--limit", str(config["limit_per_manifest"]),
               "--seed", str(config["seed"]), "--thinking", controls["thinking"],
               "--effort", controls["reasoning_effort"], "--max-tokens", str(controls["max_tokens"]),
               "--timeout", str(controls["timeout"]), "--max-context-chars", str(controls["max_context_chars"]),
               '--max-requests', str(controls['max_requests_per_sample']),
               '--max-output-tokens', str(controls['max_output_tokens_per_sample']),
               '--empty-retries', str(controls['empty_response_retries']),
               '--max-consecutive-errors', str(controls['max_consecutive_errors'])]
    command += ['--http-attempts', str(controls['max_stage_requests'])]
    command += ['--audit-guide', config['audit_guide']['mode']]
    if config['audit_guide']['path']:
        command += ['--guide-file', config['audit_guide']['path']]
    if config.get('selection_file'):
        command += ['--selection', config['selection_file']]
    for cohort in config["cohorts"]:
        command += ["--manifest", cohort["path"]]
    if 'expected_samples' in config:
        command += ['--expected-samples', str(config['expected_samples'])]
    if config["context_index"]:
        command += ["--context-index", config["context_index"]]
    else:
        command.append("--function-only")
    if args.action == "retry":
        command.append("--retry-failed")
    # exec preserves PID ownership for the manager's targeted stop command.
    import os
    os.execv(sys.executable, command)


if __name__ == "__main__":
    main()
