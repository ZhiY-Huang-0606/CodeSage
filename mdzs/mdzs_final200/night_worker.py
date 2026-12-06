#!/usr/bin/env python3
"""Detached supervisor: one run and at most one bounded failed-stage retry pass."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from final_manager import run_command
from run_api_eval import atomic_json


def main():
    p=argparse.ArgumentParser();p.add_argument('--project',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--action',choices=('night','resume','retry'),required=True)
    p.add_argument('--model',default='deepseek-v4-pro');p.add_argument('--lock-fd',type=int,required=True)
    a=p.parse_args();os.fstat(a.lock_fd)  # inherited lock stays open for the entire worker lifetime
    tool=Path(__file__).resolve().parent
    atomic_json(a.output/'worker_identity.json',dict(pid=os.getpid(),
        proc_pid=int(Path('/proc/self/stat').read_text().split()[0]),
        pid_namespace=os.readlink('/proc/self/ns/pid')))
    state={'pid':os.getpid(),'action':a.action,'started_at':datetime.now(timezone.utc).isoformat(),
           'phases':[],'state':'running'}
    child=None;stopped=False
    def stop(signum,frame):
        nonlocal stopped
        stopped=True
        print('收到暂停请求，等待当前阶段保存。',flush=True)
        if child is not None and child.poll() is None:
            try: child.send_signal(signal.SIGTERM)
            except ProcessLookupError: pass
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    def launch(command,name):
        nonlocal child
        if stopped:return 3
        child=subprocess.Popen(command,stdin=subprocess.DEVNULL)
        if stopped and child.poll() is None:
            child.send_signal(signal.SIGTERM)
        rc=child.wait()
        state['phases'].append({'name':name,'exit_code':rc})
        atomic_json(a.output/'execution.json',state)
        return rc
    def resume_command(action):
        return [sys.executable,'-u',str(tool/'resume_run.py'),'--project',str(a.project),
                '--output',str(a.output),'--action',action]
    atomic_json(a.output/'execution.json',state)
    try:
        command=run_command(a.project,a.output,a.model) if a.action=='night' else resume_command(a.action)
        rc=launch(command,a.action)
        # No new retry budget is granted: the core retains the stage and sample counters.
        summary_path=a.output/'suite_summary.json'
        if rc==2 and not stopped and a.action!='retry' and summary_path.exists():
            summary=json.loads(summary_path.read_text())
            if summary.get('audit_errors') and not summary.get('stop_reason'):
                print('执行一次失败阶段补跑；累计每阶段10次、每样本30次上限不重置。',flush=True)
                rc=launch(resume_command('retry'),'bounded_failed_stage_retry')
        state['state']='paused' if stopped or rc==3 else 'finished' if rc==0 else 'stopped_with_errors'
        state['exit_code']=rc
        if (a.output/'run.json').exists():
            from report_final import generate
            generate(a.output)
        return rc
    except Exception as exc:
        state['state']='supervisor_error';state['error']=f'{type(exc).__name__}: {exc}'
        print('夜间任务停止：'+state['error'],flush=True)
        return 2
    finally:
        state['finished_at']=datetime.now(timezone.utc).isoformat()
        atomic_json(a.output/'execution.json',state)


if __name__=='__main__':
    raise SystemExit(main())
