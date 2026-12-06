"""Tests for VerifierAgent: syntax, regression, security, and code quality checks."""

import pytest
from codesage.agents.verifier import VerifierAgent, VerifyResult


@pytest.fixture
def verifier():
    return VerifierAgent()


# ═══════════════════════════════════════════════════════════════
# _check_syntax
# ═══════════════════════════════════════════════════════════════

class TestCheckSyntax:

    def test_valid_python_code(self, verifier, sample_python_sqli_fixed):
        result = verifier._check_syntax(sample_python_sqli_fixed, "python")
        assert result.passed is True
        assert result.stage == "compile"

    def test_syntax_error_python(self, verifier):
        result = verifier._check_syntax("def foo(:", "python")
        assert result.passed is False
        assert "syntax" in result.message.lower()

    def test_empty_code(self, verifier):
        result = verifier._check_syntax("", "python")
        assert result.passed is False
        assert "empty" in result.message.lower()

    def test_empty_code_whitespace_only(self, verifier):
        result = verifier._check_syntax("   \n  \t  ", "python")
        assert result.passed is False

    def test_balanced_braces_c(self, verifier):
        result = verifier._check_syntax("int main() { return 0; }", "c")
        assert result.passed is True

    def test_unbalanced_braces_c(self, verifier):
        result = verifier._check_syntax("int main() { return 0;", "c")
        assert result.passed is False
        assert "braces" in result.message.lower()

    def test_balanced_braces_java(self, verifier):
        result = verifier._check_syntax("class Foo { void bar() {} }", "java")
        assert result.passed is True

    def test_unbalanced_braces_java(self, verifier):
        result = verifier._check_syntax("class Foo { void bar() {}", "java")
        assert result.passed is False

    def test_python_snippet_wrapped(self, verifier):
        """Single-line fix like cursor.execute(query, (x,)) should be wrapped for parsing."""
        result = verifier._check_syntax('cursor.execute(query, (username,))', "python")
        assert result.passed is True

    def test_unknown_language_passes(self, verifier):
        """Unsupported language should pass syntax check (no checker configured)."""
        result = verifier._check_syntax("some code here", "ruby")
        assert result.passed is True


# ═══════════════════════════════════════════════════════════════
# _check_regression
# ═══════════════════════════════════════════════════════════════

class TestCheckRegression:

    def test_no_original_code_skips(self, verifier):
        from codesage.agents.fixer import FixResult
        fix = FixResult("CWE-89", "", "", "", "new code", "", "", "minimal")
        result = verifier._check_regression(fix, "", "python")
        assert result.passed is True
        assert "skip" in result.message.lower()

    def test_no_change_detected(self, verifier, make_fix_result):
        code = "x = 1"
        fix = make_fix_result(original_code=code, fixed_code=code)
        result = verifier._check_regression(fix, code, "python")
        assert result.passed is False
        assert "did not change" in result.message.lower()

    def test_minimal_fix_passes(self, verifier, make_fix_result,
                                sample_python_sqli, sample_python_sqli_fixed):
        fix = make_fix_result(
            original_code=sample_python_sqli,
            fixed_code=sample_python_sqli_fixed,
        )
        result = verifier._check_regression(fix, sample_python_sqli, "python")
        assert result.passed is True
        assert "regression" in result.stage

    def test_drastic_change_fails(self, verifier, make_fix_result):
        """A completely different code block should fail regression."""
        fix = make_fix_result(
            original_code="x = 1\ny = 2\nz = 3",
            fixed_code="import os\nimport sys\nimport json\nimport re\nimport time\n",
        )
        result = verifier._check_regression(fix, "", "python")
        assert result.passed is False

    def test_expanded_too_many_lines(self, verifier):
        """Fix that expands from 2 to 15 lines with high char similarity should fail."""
        from codesage.agents.fixer import FixResult
        orig = "line_1\nline_2"
        fixed = "\n".join(f"line_{i}" for i in range(15))
        fix = FixResult("CWE-89", "", "", orig, fixed, "", "", "minimal")
        result = verifier._check_regression(fix, orig, "python")
        assert result.passed is False
        assert "expanded" in result.message.lower()

    def test_single_line_fix_passes(self, verifier, make_fix_result):
        orig = 'query = f"SELECT * FROM users WHERE name = \'{username}\'"'
        fixed = 'query = "SELECT * FROM users WHERE name = ?"'
        fix = make_fix_result(original_code=orig, fixed_code=fixed)
        result = verifier._check_regression(fix, orig, "python")
        assert result.passed is True


# ═══════════════════════════════════════════════════════════════
# _check_security
# ═══════════════════════════════════════════════════════════════

class TestCheckSecurity:

    # ── CWE-89 (SQL Injection) ──

    def test_sqli_fix_with_parameterized_query_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code='cursor.execute("SELECT * FROM users WHERE name = ?", (name,))',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    def test_sqli_fix_with_prepared_statement_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code='PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\nstmt.setInt(1, userId);\nstmt.executeQuery();',
        )
        result = verifier._check_security(fix, "java")
        assert result.passed is True

    def test_sqli_fix_with_fstring_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code='cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    def test_sqli_fix_with_format_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code='cursor.execute("SELECT * FROM users WHERE name = \'{}\'".format(name))',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    def test_sqli_fix_with_string_concat_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code='cursor.execute("SELECT * FROM users WHERE name = \'" + name + "\'")',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    def test_sqli_no_sql_code_skips_required_check(self, verifier, make_fix_result):
        """Fix without SQL keywords shouldn't be penalized for missing param patterns."""
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            fixed_code="x = sanitize(user_input)",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    # ── CWE-79 (XSS) ──

    def test_xss_fix_with_textcontent_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-79",
            fixed_code="element.textContent = userInput;",
        )
        result = verifier._check_security(fix, "javascript")
        assert result.passed is True

    def test_xss_fix_with_innerhtml_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-79",
            fixed_code="element.innerHTML = userInput;",
        )
        result = verifier._check_security(fix, "javascript")
        assert result.passed is False

    # ── CWE-78 (Command Injection) ──

    def test_cmdi_fix_with_shell_false_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-78",
            fixed_code='subprocess.run(["ping", host], shell=False)',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    def test_cmdi_fix_with_os_system_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-78",
            fixed_code='os.system("ping " + host)',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    # ── CWE-502 (Deserialization) ──

    def test_deser_fix_with_json_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-502",
            fixed_code="data = json.loads(user_input)",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    def test_deser_fix_with_pickle_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-502",
            fixed_code="data = pickle.loads(user_input)",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    # ── CWE-327 (Weak Crypto) ──

    def test_crypto_fix_with_sha256_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-327",
            fixed_code="hash = hashlib.sha256(password).hexdigest()",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    def test_crypto_fix_with_md5_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-327",
            fixed_code="hash = hashlib.md5(password).hexdigest()",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    # ── CWE-798 (Hardcoded Credentials) ──

    def test_creds_fix_with_environ_passes(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-798",
            fixed_code="API_KEY = os.environ.get('API_KEY')",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True

    def test_creds_fix_with_hardcoded_key_fails(self, verifier, make_fix_result):
        fix = make_fix_result(
            vuln_cwe_id="CWE-798",
            fixed_code='API_KEY = "sk-abc123def456"',
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is False

    # ── Unknown / unsupported CWE ──

    def test_unknown_cwe_passes(self, verifier, make_fix_result):
        """CWE without defined patterns should pass by default."""
        fix = make_fix_result(
            vuln_cwe_id="CWE-99999",
            fixed_code="anything here",
        )
        result = verifier._check_security(fix, "python")
        assert result.passed is True


# ═══════════════════════════════════════════════════════════════
# _check_code_quality
# ═══════════════════════════════════════════════════════════════

class TestCheckCodeQuality:

    def test_clean_fix_passes(self, verifier):
        result = verifier._check_code_quality(
            "x = sanitize(input_data)", "x = input_data", "python"
        )
        assert result.passed is True

    def test_console_log_fails(self, verifier):
        result = verifier._check_code_quality(
            'console.log("debug"); x = 1;', "x = 1;", "javascript"
        )
        assert result.passed is False

    def test_print_statement_fails(self, verifier):
        result = verifier._check_code_quality(
            'print("debug"); x = 1', "x = 1", "python"
        )
        assert result.passed is False

    def test_todo_comment_fails(self, verifier):
        result = verifier._check_code_quality(
            "// TODO: implement validation\nx = 1;", "x = 1;", "java"
        )
        assert result.passed is False

    def test_fixme_comment_fails(self, verifier):
        result = verifier._check_code_quality(
            "// FIXME: review this\nx = 1;", "x = 1;", "java"
        )
        assert result.passed is False

    def test_identical_code_fails(self, verifier):
        code = "x = 1"
        result = verifier._check_code_quality(code, code, "python")
        assert result.passed is False
        assert "identical" in result.message.lower()

    def test_expanded_too_many_lines_fails(self, verifier):
        orig = "x = 1"
        fixed = "\n".join(f"line_{i}" for i in range(10))
        result = verifier._check_code_quality(fixed, orig, "python")
        assert result.passed is False


# ═══════════════════════════════════════════════════════════════
# verify (integration of all stages)
# ═══════════════════════════════════════════════════════════════

class TestVerify:

    def test_verify_sets_verification_passed_true(self, verifier, make_fix_result):
        from codesage.agents.workflow import AuditTask
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            original_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',
            fixed_code='query = "SELECT * FROM users WHERE name = ?"\ncursor.execute(query, (name,))',
        )
        task = AuditTask(
            filepath="test.py",
            language="python",
            source_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"\ncursor.execute(query)',
        )
        task.fixes = [fix]
        verifier.verify(task)
        assert fix.verification_passed is True

    def test_verify_sets_verification_passed_false_on_security_fail(self, verifier, make_fix_result):
        from codesage.agents.workflow import AuditTask
        fix = make_fix_result(
            vuln_cwe_id="CWE-89",
            original_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',
            fixed_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"',  # still vulnerable
        )
        task = AuditTask(
            filepath="test.py",
            language="python",
            source_code='query = f"SELECT * FROM users WHERE name = \'{name}\'"\ncursor.execute(query)',
        )
        task.fixes = [fix]
        verifier.verify(task)
        assert fix.verification_passed is False
        assert fix.verification_message != ""

    def test_verify_stops_after_syntax_failure(self, verifier):
        """When syntax fails, remaining stages are skipped."""
        from codesage.agents.workflow import AuditTask
        from codesage.agents.fixer import FixResult
        fix = FixResult("CWE-89", "", "", "orig", "", "", "", "minimal")
        task = AuditTask(
            filepath="test.py",
            language="python",
            source_code="x = 1",
        )
        task.fixes = [fix]
        results = verifier.verify(task)
        # Only compile check should run (empty fixed_code → syntax fail)
        assert len(results) == 1
        assert results[0].stage == "compile"
        assert results[0].passed is False
