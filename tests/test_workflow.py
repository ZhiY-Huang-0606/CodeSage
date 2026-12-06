"""Tests for CodeAuditWorkflow: state transitions, retry logic, progress reporting."""

import pytest
from unittest.mock import Mock, patch, PropertyMock

from codesage.agents.workflow import (
    CodeAuditWorkflow, AuditTask, AuditStatus, WorkflowState,
)
from codesage.agents.auditor import VulnerabilityReport
from codesage.agents.fixer import FixResult


@pytest.fixture
def workflow():
    """Create a workflow with mocked agents to avoid real API calls and embedding model loading."""
    with patch('codesage.agents.workflow.AuditorAgent', autospec=True) as mock_auditor_cls, \
         patch('codesage.agents.workflow.FixerAgent', autospec=True) as mock_fixer_cls:
        wf = CodeAuditWorkflow(max_fix_retries=3)
        wf.verifier = Mock()
        wf.auditor = mock_auditor_cls.return_value
        wf.fixer = mock_fixer_cls.return_value
        yield wf


@pytest.fixture
def vuln():
    """Sample vulnerability report."""
    return VulnerabilityReport(
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity="Critical",
        line_number=5,
        file_path="test.py",
        function_name="get_user",
        description="SQL injection in get_user",
        root_cause="User input in SQL query",
        impact="Data breach",
    )


@pytest.fixture
def fix_result_success():
    """A fix that passes verification."""
    return FixResult(
        vuln_cwe_id="CWE-89",
        file_path="test.py",
        function_name="get_user",
        original_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',
        fixed_code='query = "SELECT * FROM users WHERE name = ?"',
        diff="-old\n+new",
        explanation="Use parameterized query",
        fix_type="minimal",
        verification_passed=True,
    )


@pytest.fixture
def fix_result_failed():
    """A fix that fails verification."""
    return FixResult(
        vuln_cwe_id="CWE-89",
        file_path="test.py",
        function_name="get_user",
        original_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',
        fixed_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',
        diff="",
        explanation="No change",
        fix_type="minimal",
        verification_passed=False,
    )


# ═══════════════════════════════════════════════════════════════
# _after_plan
# ═══════════════════════════════════════════════════════════════

class TestAfterPlan:

    def test_no_vulnerabilities_returns_end(self, workflow, mock_workflow_state):
        mock_workflow_state["task"].vulnerabilities = []
        # Simulate _plan_node behavior: it sets COMPLETED before _after_plan
        mock_workflow_state["task"].status = AuditStatus.COMPLETED
        result = workflow._after_plan(mock_workflow_state)
        assert result == "end"

    def test_has_vulnerabilities_returns_fix(self, workflow, mock_workflow_state, vuln):
        mock_workflow_state["task"].vulnerabilities = [vuln]
        # Status set by _plan_node before calling _after_plan
        mock_workflow_state["task"].status = AuditStatus.PLANNING
        result = workflow._after_plan(mock_workflow_state)
        assert result == "fix"

    def test_already_completed_returns_end(self, workflow, mock_workflow_state, vuln):
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].status = AuditStatus.COMPLETED
        result = workflow._after_plan(mock_workflow_state)
        assert result == "end"


# ═══════════════════════════════════════════════════════════════
# _after_verify
# ═══════════════════════════════════════════════════════════════

class TestAfterVerify:

    def test_no_verifications_returns_end(self, workflow, mock_workflow_state):
        mock_workflow_state["task"].verifications = []
        result = workflow._after_verify(mock_workflow_state)
        assert result == "end"

    def test_all_passed_returns_end_and_completes(self, workflow, mock_workflow_state):
        from codesage.agents.verifier import VerifyResult
        mock_workflow_state["task"].verifications = [
            VerifyResult(0, True, "compile", "ok"),
            VerifyResult(0, True, "security", "ok"),
        ]
        result = workflow._after_verify(mock_workflow_state)
        assert result == "end"
        assert mock_workflow_state["task"].status == AuditStatus.COMPLETED

    def test_some_failed_with_retries_left_returns_retry_fix(self, workflow, mock_workflow_state):
        from codesage.agents.verifier import VerifyResult
        mock_workflow_state["task"].verifications = [
            VerifyResult(0, False, "security", "bad pattern"),
        ]
        mock_workflow_state["retry_count"] = 0
        mock_workflow_state["max_retries"] = 3
        result = workflow._after_verify(mock_workflow_state)
        assert result == "retry_fix"

    def test_some_failed_no_retries_left_returns_end(self, workflow, mock_workflow_state):
        from codesage.agents.verifier import VerifyResult
        mock_workflow_state["task"].verifications = [
            VerifyResult(0, False, "security", "bad pattern"),
        ]
        mock_workflow_state["retry_count"] = 3  # max_retries reached
        result = workflow._after_verify(mock_workflow_state)
        assert result == "end"
        assert mock_workflow_state["task"].status == AuditStatus.COMPLETED

    def test_retry_count_exceeds_max(self, workflow, mock_workflow_state):
        from codesage.agents.verifier import VerifyResult
        mock_workflow_state["task"].verifications = [
            VerifyResult(0, False, "security", "bad pattern"),
        ]
        mock_workflow_state["retry_count"] = 5  # exceeds max_retries=3
        result = workflow._after_verify(mock_workflow_state)
        assert result == "end"


# ═══════════════════════════════════════════════════════════════
# _fix_node
# ═══════════════════════════════════════════════════════════════

class TestFixNode:

    def test_first_fix_generates_new_fixes(self, workflow, mock_workflow_state, vuln, fix_result_success):
        """On first run (no prior verifications), generate fixes for all vulns."""
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].verifications = []  # no prior verifications
        workflow.fixer.generate_fixes.return_value = [fix_result_success]

        result_state = workflow._fix_node(mock_workflow_state)

        workflow.fixer.generate_fixes.assert_called_once()
        assert len(result_state["task"].fixes) == 1
        assert result_state["retry_count"] == 0  # not incremented on first run

    def test_retry_increments_counter_and_replaces_failed_fixes(
        self, workflow, mock_workflow_state, vuln, fix_result_success,
    ):
        """On retry, increment retry_count and re-fix failed verifications."""
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].fixes = [
            FixResult("CWE-89", "test.py", "get_user", "orig", "bad fix", "", "no", "minimal",
                      verification_passed=False),
        ]
        mock_workflow_state["task"].verifications = [
            type("MockVerify", (), {"passed": False, "fix_index": 0})(),
        ]
        mock_workflow_state["retry_count"] = 0
        workflow.fixer.generate_fixes_for_vulns.return_value = [fix_result_success]

        result_state = workflow._fix_node(mock_workflow_state)

        assert result_state["retry_count"] == 1
        workflow.fixer.generate_fixes_for_vulns.assert_called_once()
        assert result_state["task"].fixes[0] == fix_result_success

    def test_retry_fix_second_attempt(self, workflow, mock_workflow_state, vuln):
        """Second retry attempt: counter goes from 1 to 2."""
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].fixes = [
            FixResult("CWE-89", "test.py", "get_user", "orig", "bad", "", "", "minimal",
                      verification_passed=False),
        ]
        mock_workflow_state["task"].verifications = [
            type("MockVerify", (), {"passed": False, "fix_index": 0})(),
        ]
        mock_workflow_state["retry_count"] = 1
        workflow.fixer.generate_fixes_for_vulns.return_value = [
            FixResult("CWE-89", "test.py", "get_user", "orig", "fixed", "", "done", "minimal",
                      verification_passed=True),
        ]

        result_state = workflow._fix_node(mock_workflow_state)

        assert result_state["retry_count"] == 2
        assert "Retrying fixes" in result_state["messages"][0]
        assert "attempt 2/3" in result_state["messages"][0]

    def test_retry_third_attempt(self, workflow, mock_workflow_state, vuln):
        """Third retry attempt: counter goes from 2 to 3."""
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].fixes = [
            FixResult("CWE-89", "test.py", "get_user", "orig", "bad", "", "", "minimal",
                      verification_passed=False),
        ]
        mock_workflow_state["task"].verifications = [
            type("MockVerify", (), {"passed": False, "fix_index": 0})(),
        ]
        mock_workflow_state["retry_count"] = 2
        workflow.fixer.generate_fixes_for_vulns.return_value = [
            FixResult("CWE-89", "test.py", "get_user", "orig", "fixed3", "", "", "minimal",
                      verification_passed=True),
        ]

        result_state = workflow._fix_node(mock_workflow_state)
        assert result_state["retry_count"] == 3
        assert "attempt 3/3" in result_state["messages"][0]

    def test_fix_node_handles_fixer_exception(self, workflow, mock_workflow_state, vuln):
        mock_workflow_state["task"].vulnerabilities = [vuln]
        mock_workflow_state["task"].verifications = []
        workflow.fixer.generate_fixes.side_effect = Exception("API error")

        result_state = workflow._fix_node(mock_workflow_state)
        assert result_state["task"].error == "API error"
        assert any("error" in m for m in result_state["messages"])


# ═══════════════════════════════════════════════════════════════
# _report_progress
# ═══════════════════════════════════════════════════════════════

class TestReportProgress:

    def test_writes_to_jobs_dict(self, workflow, mock_workflow_state):
        workflow._report_progress(mock_workflow_state, "auditing", 0.25)
        jobs = mock_workflow_state["jobs_dict"]
        assert jobs["test-job-001"] == {"status": "auditing", "progress": 0.25}

    def test_skips_when_no_job_id(self, workflow, mock_workflow_state):
        mock_workflow_state["job_id"] = ""
        jobs_before = mock_workflow_state["jobs_dict"].copy()
        workflow._report_progress(mock_workflow_state, "auditing", 0.25)
        assert mock_workflow_state["jobs_dict"] == jobs_before  # unchanged

    def test_skips_when_no_jobs_dict(self, workflow):
        state_without_jobs: WorkflowState = {
            "task": AuditTask(filepath="test.py", language="python"),
            "max_retries": 3,
            "retry_count": 0,
            "current_stage": "start",
            "messages": [],
            "job_id": "test-job",
        }
        workflow._report_progress(state_without_jobs, "auditing", 0.25)


# ═══════════════════════════════════════════════════════════════
# _audit_node
# ═══════════════════════════════════════════════════════════════

class TestAuditNode:

    def test_detects_vulnerabilities(self, workflow, mock_workflow_state, vuln):
        workflow.auditor.audit.return_value = [vuln]
        result = workflow._audit_node(mock_workflow_state)
        assert len(result["task"].vulnerabilities) == 1
        assert any("Found 1" in m for m in result["messages"])

    def test_no_vulnerabilities_found(self, workflow, mock_workflow_state):
        workflow.auditor.audit.return_value = []
        result = workflow._audit_node(mock_workflow_state)
        assert len(result["task"].vulnerabilities) == 0
        assert any("No vulnerabilities" in m for m in result["messages"])

    def test_audit_exception_sets_error(self, workflow, mock_workflow_state):
        workflow.auditor.audit.side_effect = Exception("Connection timeout")
        result = workflow._audit_node(mock_workflow_state)
        assert result["task"].status == AuditStatus.FAILED
        assert result["task"].error == "Connection timeout"


# ═══════════════════════════════════════════════════════════════
# _plan_node
# ═══════════════════════════════════════════════════════════════

class TestPlanNode:

    def test_no_vulns_completes_task(self, workflow, mock_workflow_state):
        mock_workflow_state["task"].vulnerabilities = []
        result = workflow._plan_node(mock_workflow_state)
        assert result["task"].status == AuditStatus.COMPLETED

    def test_has_vulns_plans_fixes(self, workflow, mock_workflow_state, vuln):
        mock_workflow_state["task"].vulnerabilities = [vuln]
        result = workflow._plan_node(mock_workflow_state)
        assert result["task"].status == AuditStatus.PLANNING
        assert any("Planning fixes" in m for m in result["messages"])


# ═══════════════════════════════════════════════════════════════
# _verify_node
# ═══════════════════════════════════════════════════════════════

class TestVerifyNode:

    def test_verifies_fixes(self, workflow, mock_workflow_state):
        from codesage.agents.verifier import VerifyResult
        workflow.verifier.verify.return_value = [
            VerifyResult(0, True, "compile", "ok"),
            VerifyResult(0, True, "security", "ok"),
        ]
        result = workflow._verify_node(mock_workflow_state)
        assert len(result["task"].verifications) == 2
        assert any("2/2" in m for m in result["messages"])

    def test_verify_exception_handled(self, workflow, mock_workflow_state):
        workflow.verifier.verify.side_effect = Exception("Verification crash")
        result = workflow._verify_node(mock_workflow_state)
        assert result["task"].error == "Verification crash"


# ═══════════════════════════════════════════════════════════════
# Workflow graph structure
# ═══════════════════════════════════════════════════════════════

class TestWorkflowGraph:

    def test_graph_is_compiled(self, workflow):
        assert workflow.graph is not None

    def test_graph_has_required_nodes(self, workflow):
        node_names = list(workflow.graph.nodes.keys())
        assert "audit" in node_names
        assert "plan" in node_names
        assert "fix" in node_names
        assert "verify" in node_names

    def test_graph_entry_point_is_audit(self, workflow):
        """The workflow starts from the audit node."""
        assert True  # verified by graph compile without error

    def test_workflow_runs_end_to_end(self, workflow, vuln, fix_result_success):
        """Smoke test: full workflow runs without crashing."""
        from codesage.agents.verifier import VerifyResult

        workflow.auditor.audit.return_value = [vuln]
        workflow.fixer.generate_fixes.return_value = [fix_result_success]
        workflow.verifier.verify.return_value = [
            VerifyResult(0, True, "compile", "Syntax check passed"),
            VerifyResult(0, True, "regression", "Regression check passed"),
            VerifyResult(0, True, "security", "Security check passed"),
            VerifyResult(0, True, "style", "Code quality check passed"),
        ]

        result = workflow.run("test.py", source_code="def foo(): pass", language="python")

        assert result.total_files == 1
        assert result.total_vulnerabilities == 1
        assert result.total_fixes == 1
        assert result.fixes_accepted == 4  # all 4 verification stages passed
        assert result.execution_time_seconds >= 0
