"""CodeSage main entry point — CLI and server launcher."""

import sys
from pathlib import Path


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="CodeSage - LLM-Powered Code Security Audit & Repair Agent",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # serve
    serve_parser = subparsers.add_parser("serve", help="Start the API server")
    serve_parser.add_argument("--host", default="0.0.0.0")
    serve_parser.add_argument("--port", type=int, default=8000)
    serve_parser.add_argument("--reload", action="store_true")

    # audit
    audit_parser = subparsers.add_parser("audit", help="Audit a file or directory")
    audit_parser.add_argument("path", help="File or directory to audit")
    audit_parser.add_argument("--backend", default=None, help="LLM backend")
    audit_parser.add_argument("--model", default=None, help="LLM model")
    audit_parser.add_argument("--glob", default="**/*.py", help="Glob pattern for directories")
    audit_parser.add_argument("--output", "-o", default=None, help="Output report file")

    # build-kb
    kb_parser = subparsers.add_parser("build-kb", help="Build the security knowledge base")
    kb_parser.add_argument("--force", action="store_true", help="Force rebuild")

    # query-kb
    q_parser = subparsers.add_parser("query-kb", help="Query the knowledge base")
    q_parser.add_argument("query", help="Search query")
    q_parser.add_argument("--top-k", type=int, default=5)

    args = parser.parse_args()

    if args.command == "serve":
        _cmd_serve(args)
    elif args.command == "audit":
        _cmd_audit(args)
    elif args.command == "build-kb":
        _cmd_build_kb(args)
    elif args.command == "query-kb":
        _cmd_query_kb(args)
    else:
        parser.print_help()


def _get_network_ips():
    """Detect local network IP addresses."""
    import socket
    ips = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    # Fallback: try connecting to a dummy address
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if not ip.startswith("127."):
            ips.add(ip)
        s.close()
    except Exception:
        pass
    return sorted(ips)


def _cmd_serve(args):
    from codesage.api import app
    import uvicorn

    # Detect network IPs
    network_ips = _get_network_ips()

    port = args.port
    local_url = f"http://localhost:{port}"
    print()
    print(f"  \033[1m➜\033[0m  Local:   {local_url}/")
    for ip in network_ips:
        print(f"  \033[1m➜\033[0m  Network: http://{ip}:{port}/")
    print()
    print("  Press Ctrl+C to stop")
    print()

    if args.reload:
        uvicorn.run(
            "codesage.api.routes:app",
            host=args.host,
            port=args.port,
            reload=True,
            log_level="warning",
        )
    else:
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level="warning",
        )


def _cmd_audit(args):
    from codesage.agents.workflow import CodeAuditWorkflow
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel

    console = Console()
    path = Path(args.path)

    workflow = CodeAuditWorkflow(llm_backend=args.backend, model_name=args.model)

    if path.is_file():
        console.print(f"[bold]Auditing file:[/] {path}")
        result = workflow.run(str(path))
    elif path.is_dir():
        console.print(f"[bold]Auditing project:[/] {path}")
        result = workflow.run_project(str(path), args.glob)
    else:
        console.print(f"[red]Path not found:[/] {path}")
        sys.exit(1)

    # Display results
    console.print()
    console.print(Panel.fit(
        f"[bold]Audit Complete[/]\n"
        f"Files analyzed: {result.total_files}\n"
        f"Vulnerabilities found: {result.total_vulnerabilities}\n"
        f"Fixes generated: {result.total_fixes}\n"
        f"Fixes accepted: {result.fixes_accepted}\n"
        f"Time: {result.execution_time_seconds:.1f}s",
        title="CodeSage Report"
    ))

    if result.tasks:
        for task in result.tasks:
            if task.vulnerabilities:
                table = Table(title=f"Vulnerabilities in {task.filepath}")
                table.add_column("CWE", style="red")
                table.add_column("Name", style="yellow")
                table.add_column("Severity", style="bold")
                table.add_column("Line", justify="right")
                table.add_column("Function")

                for v in task.vulnerabilities:
                    sev_style = {
                        "Critical": "bold red",
                        "High": "red",
                        "Medium": "yellow",
                        "Low": "dim",
                    }.get(v.severity, "")
                    table.add_row(
                        v.cwe_id, v.cwe_name,
                        f"[{sev_style}]{v.severity}[/]",
                        str(v.line_number), v.function_name
                    )

                console.print(table)

                for f in task.fixes:
                    console.print(Panel(
                        f"[bold]Fix for {f.vuln_cwe_id}[/]\n"
                        f"Function: {f.function_name}\n"
                        f"Verified: {'[green]Yes[/]' if f.verification_passed else '[red]No[/]'}\n\n"
                        f"[dim]{f.explanation}[/]",
                        title="Fix Detail"
                    ))

    if args.output:
        import json
        output_data = {
            "total_files": result.total_files,
            "total_vulnerabilities": result.total_vulnerabilities,
            "total_fixes": result.total_fixes,
            "fixes_accepted": result.fixes_accepted,
            "execution_time_seconds": result.execution_time_seconds,
            "tasks": [],
        }
        for task in result.tasks:
            output_data["tasks"].append({
                "filepath": task.filepath,
                "language": task.language,
                "status": task.status.value,
                "vulnerabilities": [
                    {
                        "cwe_id": v.cwe_id,
                        "cwe_name": v.cwe_name,
                        "severity": v.severity,
                        "line_number": v.line_number,
                        "function_name": v.function_name,
                        "description": v.description,
                        "root_cause": v.root_cause,
                        "impact": v.impact,
                        "cvss_score": v.cvss_score,
                    }
                    for v in task.vulnerabilities
                ],
                "fixes": [
                    {
                        "cwe_id": f.vuln_cwe_id,
                        "function_name": f.function_name,
                        "diff": f.diff,
                        "explanation": f.explanation,
                        "verification_passed": f.verification_passed,
                    }
                    for f in task.fixes
                ],
            })
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        console.print(f"\n[green]Report saved to:[/] {args.output}")


def _cmd_build_kb(args):
    from codesage.knowledge import build_knowledge_base
    kb = build_knowledge_base(force_rebuild=args.force)
    print(f"Knowledge base built with {kb.count()} documents.")


def _cmd_query_kb(args):
    from codesage.knowledge import get_retriever
    retriever = get_retriever()
    results = retriever.retrieve(args.query, top_k=args.top_k)
    for i, r in enumerate(results):
        print(f"\n--- Result {i + 1} (score: {r['score']:.4f}) ---")
        print(f"ID: {r['id']}")
        print(f"Metadata: {r['metadata']}")
        print(r["content"][:500])


if __name__ == "__main__":
    main()
