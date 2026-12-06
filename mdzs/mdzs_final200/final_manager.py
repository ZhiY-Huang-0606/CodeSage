#!/usr/bin/env python3
"""Plan, launch and stop only this experiment; no key is placed on a command line."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

from prepare_final import validate_prepared
from run_api_eval import atomic_json, atomic_text


TOOL = Path(__file__).resolve().parent


def run_command(project, output=None, model='deepseek-v4-pro'):
    frozen = TOOL/'inputs/prepared.json'
    prepared = validate_prepared(frozen)
    command = [sys.executable,'-u',str(TOOL/'run_api_eval.py'),'--project',str(project),
        '--model',model,'--limit','50','--seed','42','--expected-samples','200','--audit-guide','full',
        '--context-index',prepared['context_index'],'--selection',str(frozen),
        '--thinking','enabled','--effort','low','--max-tokens','16384','--timeout','180',
        '--http-attempts','10','--max-requests','30','--max-output-tokens','65536','--empty-retries','1']
    for c in prepared['cohorts']:
        command += ['--manifest',c['path']]
    command += ['--output',str(output)] if output else ['--plan']
    return command


def selected_output(explicit):
    return explicit.resolve() if explicit else Path((TOOL/'last_run.txt').read_text().strip()).resolve()


def worker_matches(output):
    path = output/'worker.json'
    if not path.exists():
        return None
    pid = json.loads(path.read_text())['pid']
    if type(pid) is not int or pid<=1:
        return None
    identity_path = output/'worker_identity.json'
    identity = json.loads(identity_path.read_text()) if identity_path.exists() else {}
    proc_pid = identity.get('proc_pid', pid)
    if identity and (identity.get('pid') != pid or
                     identity.get('pid_namespace') != os.readlink('/proc/self/ns/pid')):
        return None
    try:
        proc = Path('/proc')/str(proc_pid)
        if os.readlink(proc/'ns/pid') != os.readlink('/proc/self/ns/pid'):
            return None
        argv = (proc/'cmdline').read_bytes().split(b'\0')
    except FileNotFoundError:
        return None
    worker = str(TOOL/'night_worker.py').encode()
    if worker in argv and b'--output' in argv and argv[argv.index(b'--output')+1]==str(output).encode():
        return pid
    return None


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('plan','night','resume','retry','status','stop','report'))
    p.add_argument('output',type=Path,nargs='?')
    p.add_argument('--project',type=Path,default=Path(os.environ.get('MDZS_PROJECT','/data2/hzy/mdzs')))
    p.add_argument('--model',default=os.environ.get('MDZS_API_MODEL','deepseek-v4-pro'))
    a=p.parse_args(argv);project=a.project.resolve()
    if a.action=='plan':
        return subprocess.run(run_command(project,model=a.model)).returncode
    if a.action in {'status','stop','report'}:
        output=selected_output(a.output)
        if a.action=='report':
            from report_final import generate
            generate(output);return 0
        pid=worker_matches(output)
        print('结果目录：'+str(output))
        print('夜间进程：'+(str(pid) if pid else '未观察到活动进程'))
        if a.action=='stop':
            if pid:
                os.kill(pid,signal.SIGTERM);print('已请求暂停，当前阶段结束后保存。')
            return 0
        if (output/'final_summary.json').exists():
            from report_final import print_status
            print_status(json.loads((output/'final_summary.json').read_text()))
        else:
            print('尚未生成样本汇总，请查看 run.log。')
        if (output/'execution.json').exists():
            print('运行记录：'+json.dumps(json.loads((output/'execution.json').read_text()),ensure_ascii=False))
        return 0
    lock=(TOOL/'.night.lock').open('a')
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        raise ValueError('已有本工具的夜间进程运行；请先status，避免重复计费')
    if a.action=='night':
        if subprocess.run(run_command(project,model=a.model)).returncode:
            return 2
        parent=project/'results';parent.mkdir(parents=True,exist_ok=True)
        output=Path(tempfile.mkdtemp(prefix='mdzs_final200_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_',dir=parent))
    else:
        output=selected_output(a.output)
        config=json.loads((output/'run.json').read_text())['config']
        if config['method']!='mdzs-final200-v1':
            raise ValueError('Cannot resume another version with this final tool')
    command=[sys.executable,'-u',str(TOOL/'night_worker.py'),'--project',str(project),
        '--output',str(output),'--action',a.action,'--model',a.model,'--lock-fd',str(lock.fileno())]
    with (output/'run.log').open('ab',buffering=0) as log:
        process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
            start_new_session=True,pass_fds=(lock.fileno(),),cwd=str(project))
    atomic_json(output/'worker.json',{'pid':process.pid,'output':str(output)})
    atomic_text(TOOL/'last_run.txt',str(output)+'\n')
    lock.close()
    print('已后台启动；可关闭SSH。PID='+str(process.pid))
    print('结果目录：'+str(output))
    print('日志：'+str(output/'run.log'))
    return 0


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,KeyError) as exc:
        print('管理命令停止：'+str(exc),file=sys.stderr)
        raise SystemExit(2)
