"""
Multi-agent collaboration workflow using LangGraph.

Implements the ReAct (Reasoning + Acting) paradigm with three specialized agents:
- Auditor Agent: Vulnerability detection and classification
- Fixer Agent: Patch generation
- Verifier Agent: Validation and testing

StateGraph nodes: Start -> Audit -> Plan -> Fix -> Verify -> End
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional, TypedDict

from langgraph.graph import StateGraph, END

from codesage.agents.auditor import AuditorAgent, VulnerabilityReport
from codesage.agents.fixer import FixerAgent, FixResult
from codesage.agents.verifier import VerifierAgent, VerifyResult
from codesage.code_parser import get_parser, FileAnalysis

logger = logging.getLogger(__name__)


class AuditStatus(str, Enum):
    PENDING = "pending"
    ANALYZING = "analyzing"
    AUDITING = "auditing"
    PLANNING = "planning"
    FIXING = "fixing"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class AuditTask:
    """A single file audit task."""
    filepath: str
    language: str
    source_code: str = ""
    analysis: Optional[FileAnalysis] = None
    vulnerabilities: list[VulnerabilityReport] = field(default_factory=list)
    fixes: list[FixResult] = field(default_factory=list)
    verifications: list[VerifyResult] = field(default_factory=list)
    status: AuditStatus = AuditStatus.PENDING
    error: Optional[str] = None


@dataclass
class AuditResult:
    """Complete audit result for a project or file."""
    tasks: list[AuditTask] = field(default_factory=list)
    total_files: int = 0
    total_vulnerabilities: int = 0
    total_fixes: int = 0
    fixes_accepted: int = 0
    execution_time_seconds: float = 0.0
    summary: str = ""


class WorkflowState(TypedDict, total=False):
    """State passed between LangGraph nodes."""
    task: AuditTask
    max_retries: int
    retry_count: int
    current_stage: str
    messages: list[str]
    job_id: str
    jobs_dict: dict


class CodeAuditWorkflow:
    """
    LangGraph-based audit workflow.

    Flow:
        Start -> Audit -> Plan -> Fix -> Verify -> End
                                       ^         |
                                       |-- retry-|
    """

    def __init__(self, llm_backend: str = None, model_name: str = None,
                 max_fix_retries: int = 3, jobs_dict: dict = None):
        self.max_fix_retries = max_fix_retries
        self.jobs_dict = jobs_dict or {}
        self.auditor = AuditorAgent(backend=llm_backend, model=model_name)
        self.fixer = FixerAgent(backend=llm_backend, model=model_name)
        self.verifier = VerifierAgent()
        self.graph = self._build_graph()

    def _build_graph(self) -> StateGraph:
        workflow = StateGraph(WorkflowState)

        workflow.add_node("audit", self._audit_node)
        workflow.add_node("plan", self._plan_node)
        workflow.add_node("fix", self._fix_node)
        workflow.add_node("verify", self._verify_node)

        workflow.set_entry_point("audit")

        workflow.add_edge("audit", "plan")

        workflow.add_conditional_edges(
            "plan",
            self._after_plan,
            {"fix": "fix", "end": END},
        )

        workflow.add_edge("fix", "verify")

        workflow.add_conditional_edges(
            "verify",
            self._after_verify,
            {"end": END, "retry_plan": "plan", "retry_fix": "fix"},
        )

        return workflow.compile()

    def _audit_node(self, state: WorkflowState) -> WorkflowState:
        """Auditor agent: detect vulnerabilities."""
        task = state["task"]
        task.status = AuditStatus.AUDITING
        self._report_progress(state, "auditing", 0.25)

        try:
            # Parse code if not already done
            if task.analysis is None:
                parser = get_parser()
                task.analysis = parser.parse_source(
                    task.source_code, task.language, task.filepath
                )

            # Run auditor
            task.vulnerabilities = self.auditor.audit(task)

            if task.vulnerabilities:
                state["messages"].append(
                    f"Found {len(task.vulnerabilities)} potential vulnerabilities"
                )
            else:
                state["messages"].append("No vulnerabilities detected")

        except Exception as e:
            logger.exception("Audit failed for %s", task.filepath)
            task.status = AuditStatus.FAILED
            task.error = str(e)
            state["messages"].append(f"Audit error: {e}")

        state["current_stage"] = "audit"
        return state

    def _plan_node(self, state: WorkflowState) -> WorkflowState:
        """Planning: select fixes to apply."""
        task = state["task"]
        task.status = AuditStatus.PLANNING
        self._report_progress(state, "planning", 0.40)

        if not task.vulnerabilities:
            task.status = AuditStatus.COMPLETED
            state["messages"].append("No vulnerabilities to fix, skipping to end.")
        else:
            state["messages"].append(
                f"Planning fixes for {len(task.vulnerabilities)} vulnerabilities"
            )

        state["current_stage"] = "plan"
        return state

    def _fix_node(self, state: WorkflowState) -> WorkflowState:
        """Fixer agent: generate patches. Only re-fixes failed verifications."""
        task = state["task"]
        task.status = AuditStatus.FIXING
        self._report_progress(state, "fixing", 0.60)

        try:
            if task.verifications:
                # Retry: increment counter inside node (not conditional edge)
                # so LangGraph properly persists the state change
                state["retry_count"] += 1
                state["messages"].append(
                    f"Retrying fixes (attempt {state['retry_count']}/{state['max_retries']})"
                )
                failed_fix_indices = [
                    i for i, fix in enumerate(task.fixes)
                    if not fix.verification_passed and i < len(task.vulnerabilities)
                ]
                if failed_fix_indices:
                    failed_vulns = [task.vulnerabilities[i] for i in failed_fix_indices]
                    new_fixes = self.fixer.generate_fixes_for_vulns(
                        failed_vulns, task.source_code, task.language
                    )
                    for i, fix in zip(failed_fix_indices, new_fixes):
                        task.fixes[i] = fix
            else:
                task.fixes = self.fixer.generate_fixes(task)
            state["messages"].append(f"Generated {len(task.fixes)} fixes")
        except Exception as e:
            logger.exception("Fix generation failed")
            task.error = str(e)
            state["messages"].append(f"Fix error: {e}")

        state["current_stage"] = "fix"
        return state

    def _verify_node(self, state: WorkflowState) -> WorkflowState:
        """Verifier agent: validate fixes."""
        task = state["task"]
        task.status = AuditStatus.VERIFYING
        self._report_progress(state, "verifying", 0.80)

        try:
            task.verifications = self.verifier.verify(task)
            accepted = sum(1 for v in task.verifications if v.passed)
            state["messages"].append(
                f"Verification: {accepted}/{len(task.verifications)} fixes passed"
            )
        except Exception as e:
            logger.exception("Verification failed")
            task.error = str(e)
            state["messages"].append(f"Verify error: {e}")

        state["current_stage"] = "verify"
        return state

    def _report_progress(self, state: WorkflowState, status: str, progress: float):
        """Write progress to shared jobs_dict for WebSocket push."""
        job_id = state.get("job_id", "")
        jd = state.get("jobs_dict")
        if job_id and jd is not None:
            jd[job_id] = {"status": status, "progress": progress}

    def _after_plan(self, state: WorkflowState) -> str:
        task = state["task"]
        if task.status == AuditStatus.COMPLETED or not task.vulnerabilities:
            return "end"
        return "fix"

    def _after_verify(self, state: WorkflowState) -> str:
        task = state["task"]

        if not task.verifications:
            return "end"

        has_failed = any(not v.passed for v in task.verifications)

        if has_failed and state["retry_count"] < state["max_retries"]:
            return "retry_fix"

        task.status = AuditStatus.COMPLETED
        return "end"

    def run(self, filepath: str, source_code: str = None,
            language: str = None, job_id: str = "") -> AuditResult:
        """Run the full audit workflow on a file."""
        import time
        t0 = time.time()

        if source_code is None:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                source_code = f.read()

        if language is None:
            from codesage.code_parser import detect_language
            language = detect_language(filepath) or "unknown"

        task = AuditTask(
            filepath=filepath,
            language=language,
            source_code=source_code,
        )

        initial_state: WorkflowState = {
            "task": task,
            "max_retries": self.max_fix_retries,
            "retry_count": 0,
            "current_stage": "start",
            "messages": [],
            "job_id": job_id,
            "jobs_dict": self.jobs_dict,
        }

        final_state = self.graph.invoke(initial_state)
        final_task = final_state["task"]

        total_vulns = len(final_task.vulnerabilities)
        total_fixes = len(final_task.fixes)
        fixes_accepted = sum(
            1 for v in final_task.verifications if v.passed
        )

        result = AuditResult(
            tasks=[final_task],
            total_files=1,
            total_vulnerabilities=total_vulns,
            total_fixes=total_fixes,
            fixes_accepted=fixes_accepted,
            execution_time_seconds=time.time() - t0,
            summary=json.dumps({
                "messages": final_state["messages"],
                "vulnerabilities": [
                    {"cwe": v.cwe_id, "severity": v.severity, "line": v.line_number}
                    for v in final_task.vulnerabilities
                ],
                "fixes": [
                    {"cwe": f.vuln_cwe_id, "passed": f.verification_passed}
                    for f in final_task.fixes
                ],
            }, indent=2),
        )

        return result

    def run_project(self, project_dir: str,
                    glob_pattern: str = "**/*.py") -> AuditResult:
        """Run audit on an entire project directory."""
        import time
        t0 = time.time()

        tasks = []
        project_path = Path(project_dir)

        files = list(project_path.glob(glob_pattern))
        # Filter to supported languages
        from codesage.code_parser import detect_language
        supported_files = [f for f in files if detect_language(str(f))]

        for filepath in supported_files:
            try:
                sub_result = self.run(str(filepath))
                tasks.extend(sub_result.tasks)
            except Exception as e:
                logger.error("Failed to process %s: %s", filepath, e)

        total_vulns = sum(len(t.vulnerabilities) for t in tasks)
        total_fixes = sum(len(t.fixes) for t in tasks)
        fixes_accepted = sum(
            sum(1 for v in t.verifications if v.passed) for t in tasks
        )

        return AuditResult(
            tasks=tasks,
            total_files=len(supported_files),
            total_vulnerabilities=total_vulns,
            total_fixes=total_fixes,
            fixes_accepted=fixes_accepted,
            execution_time_seconds=time.time() - t0,
        )


def run_audit(filepath: str, llm_backend: str = None,
              model_name: str = None) -> AuditResult:
    """Convenience function to run a single-file audit."""
    workflow = CodeAuditWorkflow(llm_backend=llm_backend, model_name=model_name)
    return workflow.run(filepath)
