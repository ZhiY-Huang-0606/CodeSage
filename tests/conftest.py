"""Test fixtures and utilities for CodeSage unit tests."""

import pytest
from dataclasses import dataclass, field


# ── Sample code snippets ──

@pytest.fixture
def sample_python_sqli():
    """Python code with SQL injection vulnerability."""
    return '''import sqlite3
from flask import request

def get_user(username):
    """Get user by username."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
'''


@pytest.fixture
def sample_python_sqli_fixed():
    """Fixed version with parameterized query."""
    return '''import sqlite3
from flask import request

def get_user(username):
    """Get user by username."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))
    return cursor.fetchone()
'''


@pytest.fixture
def sample_js_xss():
    """JavaScript code with XSS vulnerability."""
    return '''function displayProfile(user) {
  const div = document.getElementById('profile');
  div.innerHTML = '<h2>' + user.name + '</h2>'
    + '<p>' + user.bio + '</p>';
}
'''


@pytest.fixture
def sample_js_xss_fixed():
    """Fixed JS with textContent."""
    return '''function displayProfile(user) {
  const div = document.getElementById('profile');
  const h2 = document.createElement('h2');
  h2.textContent = user.name;
  div.appendChild(h2);
}
'''


@pytest.fixture
def sample_java_sqli():
    """Java code with SQL injection."""
    return '''import java.sql.*;

public class UserService {
    public ResultSet getUser(String username) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/db");
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        return stmt.executeQuery(query);
    }
}
'''


# ── Mock FixResult ──

@dataclass
class MockFixResult:
    """Minimal FixResult-like object for testing verifier methods."""
    vuln_cwe_id: str = "CWE-89"
    function_name: str = "get_user"
    original_code: str = ""
    fixed_code: str = ""
    diff: str = ""
    explanation: str = ""
    fix_type: str = "minimal"
    verification_passed: bool = False
    verification_message: str = ""

    def __post_init__(self):
        if not self.original_code:
            self.original_code = 'query = f"SELECT * FROM users WHERE username = \'{username}\'"'
        if not self.fixed_code:
            self.fixed_code = 'query = "SELECT * FROM users WHERE username = ?"\ncursor.execute(query, (username,))'


@pytest.fixture
def make_fix_result():
    """Factory for creating FixResult-like objects with custom fields."""
    def _make(**kwargs):
        defaults = {
            "vuln_cwe_id": "CWE-89",
            "function_name": "get_user",
            "original_code": 'query = f"SELECT * FROM users WHERE username = \'{username}\'"',
            "fixed_code": 'query = "SELECT * FROM users WHERE username = ?"\ncursor.execute(query, (username,))',
            "diff": "",
            "explanation": "Replaced f-string with parameterized query.",
            "fix_type": "minimal",
            "verification_passed": False,
            "verification_message": "",
        }
        defaults.update(kwargs)
        return MockFixResult(**defaults)
    return _make


# ── Mock AuditTask for workflow tests ──

@pytest.fixture
def mock_task():
    """Create a mock AuditTask."""
    from codesage.agents.workflow import AuditTask
    return AuditTask(
        filepath="test.py",
        language="python",
        source_code="def foo():\n    pass\n",
    )


@pytest.fixture
def mock_workflow_state(mock_task):
    """Create a minimal WorkflowState dict."""
    return {
        "task": mock_task,
        "max_retries": 3,
        "retry_count": 0,
        "current_stage": "start",
        "messages": [],
        "job_id": "test-job-001",
        "jobs_dict": {},
    }
