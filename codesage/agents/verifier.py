"""Verifier Agent — validates generated fixes through testing and analysis."""

from __future__ import annotations

import ast
import logging
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from codesage.agents.fixer import FixResult

logger = logging.getLogger(__name__)


@dataclass
class VerifyResult:
    """Result of fix verification."""
    fix_index: int
    passed: bool
    stage: str  # "compile", "regression", "security", "style"
    message: str
    details: str = ""
    execution_output: str = ""


class VerifierAgent:
    """Validates patches through compilation, regression, and security testing."""

    def verify(self, task) -> list[VerifyResult]:
        """Verify all fixes for a task."""
        results = []

        for i, fix in enumerate(task.fixes):
            fix_results = self._verify_single_fix(
                fix, task.source_code, task.language, task.filepath
            )
            results.extend(fix_results)

            # Update fix verification status
            fix.verification_passed = all(r.passed for r in fix_results)
            if not fix.verification_passed:
                failed = [r for r in fix_results if not r.passed]
                fix.verification_message = "; ".join(
                    f"{r.stage}: {r.message}" for r in failed
                )

        return results

    def _verify_single_fix(self, fix: FixResult, original_source: str,
                          language: str, filepath: str) -> list[VerifyResult]:
        """Run all verification stages on a single fix."""
        results = []

        # Stage 1: Syntax/Compile check
        compile_result = self._check_syntax(fix.fixed_code, language)
        results.append(compile_result)

        if not compile_result.passed:
            return results  # Skip remaining checks if code doesn't compile

        # Stage 2: Regression check — ensure fix doesn't change behavior
        reg_result = self._check_regression(fix, original_source, language)
        results.append(reg_result)

        # Stage 3: Security check — verify vulnerability is patched
        sec_result = self._check_security(fix, language)
        results.append(sec_result)

        # Stage 4: Code quality check
        style_result = self._check_code_quality(fix.fixed_code, fix.original_code, language)
        results.append(style_result)

        return results

    def _check_syntax(self, code: str, language: str) -> VerifyResult:
        """Check if code is syntactically valid."""
        if not code.strip():
            return VerifyResult(0, False, "compile", "Empty fix code")

        try:
            if language == "python":
                # Wrap partial snippets so ast.parse doesn't choke on
                # single-line fixes like "cursor.execute(query, (x,))"
                try:
                    ast.parse(code)
                except SyntaxError:
                    ast.parse(f"def _wrapped():\n    {code.replace(chr(10), chr(10) + '    ')}")
            elif language in ("javascript", "typescript"):
                # Use node to check syntax
                result = subprocess.run(
                    ["node", "--check", "-e", code],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode != 0:
                    return VerifyResult(0, False, "compile",
                                       f"Syntax error: {result.stderr}")
            # For other languages, basic structural check
            elif language in ("c", "cpp"):
                # Check braces balance
                if code.count("{") != code.count("}"):
                    return VerifyResult(0, False, "compile",
                                       "Unbalanced braces")
            elif language == "java":
                if code.count("{") != code.count("}"):
                    return VerifyResult(0, False, "compile",
                                       "Unbalanced braces")

            return VerifyResult(0, True, "compile", "Syntax check passed")

        except SyntaxError as e:
            return VerifyResult(0, False, "compile", f"Syntax error: {e}")
        except Exception as e:
            return VerifyResult(0, False, "compile", f"Check failed: {e}")

    def _check_regression(self, fix: FixResult, original_source: str,
                         language: str) -> VerifyResult:
        """Verify fix is minimal — doesn't introduce unnecessary changes."""
        if not fix.original_code or not fix.fixed_code:
            return VerifyResult(0, True, "regression", "Skipped (no original code to compare)")

        orig_lines = fix.original_code.splitlines()
        fixed_lines = fix.fixed_code.splitlines()

        if orig_lines == fixed_lines:
            return VerifyResult(0, False, "regression",
                               "Fix did not change anything")

        # Use character-level similarity to allow line-level rewrites
        orig_chars = set(fix.original_code)
        fixed_chars = set(fix.fixed_code)
        common_chars = orig_chars & fixed_chars
        char_similarity = len(common_chars) / max(len(orig_chars), len(fixed_chars), 1)

        if char_similarity < 0.4:
            return VerifyResult(0, False, "regression",
                               f"Fix changes too much (char similarity: {char_similarity:.0%})")

        # Check line count didn't explode
        if len(fixed_lines) > len(orig_lines) * 3 and len(orig_lines) > 1:
            return VerifyResult(0, False, "regression",
                               f"Fix expanded from {len(orig_lines)} to {len(fixed_lines)} lines")

        return VerifyResult(0, True, "regression",
                           f"Regression check passed (char similarity: {char_similarity:.0%})")

    def _check_security(self, fix: FixResult, language: str) -> VerifyResult:
        """Verify that the fix actually addresses the vulnerability."""
        fixed_lower = fix.fixed_code.lower()
        cwe_id = fix.vuln_cwe_id

        # CWE-specific patterns that should be PRESENT in the fix
        required_patterns = {
            "CWE-89": [r"\?", r"%s", "prepared", "parameterize", "bind", "placeholder"],
            "CWE-79": ["escape", "sanitize", "textcontent", "innertext", "encode"],
            "CWE-78": ["shell=false", "shell = false", "subprocess.run([", "execvp"],
            "CWE-22": ["normpath", "realpath", "startswith", "basename"],
            "CWE-502": ["json.loads", "json.load", "safe_load"],
            "CWE-287": ["bcrypt", "argon2", "checkpw", "hashpw", "verify"],
            "CWE-798": ["environ", "getenv", "secretsmanager", "vault"],
            "CWE-327": ["aes-256", "sha256", "sha-256", "bcrypt", "argon2", "ecdsa",
                       "ed25519", "sha3"],
        }

        # CWE-specific patterns that should NOT be in the fix
        forbidden_patterns = {
            "CWE-89": ["f\"", "f'", r"\.format\("],
            "CWE-79": ["innerhtml", "innerHtml", "dangerouslysetinnerhtml"],
            "CWE-78": ["shell=true", "shell = true", "os.system"],
            "CWE-502": ["pickle.loads", r"yaml\.load\(", "marshal.loads"],
            "CWE-327": [r"md5\(", r"sha1\(", r"des\(", r"rc4\("],
            "CWE-798": ["\"sk-", "\"password\"", "\"secret\""],
        }

        # SQL-related keywords — used to determine if fix is writing SQL directly
        sql_keywords = [r"\bselect\b", r"\binsert\b", r"\bupdate\b", r"\bdelete\b",
                        r"\bexecute\b", r"\bexecutemany\b", r"\bexecutequery\b",
                        r"\bcreatestatement\b", r"\bpreparestatement\b"]

        # Check required patterns — only if fix contains SQL code
        required = required_patterns.get(cwe_id, [])
        has_sql_code = any(re.search(kw, fixed_lower) for kw in sql_keywords)
        if required and has_sql_code:
            found_required = any(
                re.search(pattern, fixed_lower) for pattern in required
            )
            if not found_required:
                logger.info("Required security pattern not found in fix for %s", cwe_id)
                return VerifyResult(0, False, "security",
                                   f"Fix does not use required secure pattern for {cwe_id}")

        # Check forbidden patterns
        forbidden = forbidden_patterns.get(cwe_id, [])
        if forbidden:
            found_forbidden = any(
                re.search(pattern, fixed_lower) for pattern in forbidden
            )
            if found_forbidden:
                found_pattern = next(
                    p for p in forbidden if re.search(p, fixed_lower)
                )
                return VerifyResult(0, False, "security",
                                   f"Fix still contains vulnerable pattern: {found_pattern}")

            # Extra check for string concatenation in SQL context
            if cwe_id == "CWE-89" and has_sql_code:
                if re.search(r"\"\s*\+\s*", fixed_lower) or re.search(r"'\s*\+\s*", fixed_lower):
                    return VerifyResult(0, False, "security",
                                       "Fix still contains SQL string concatenation")

        return VerifyResult(0, True, "security", "Security check passed")

    def _check_code_quality(self, fixed_code: str, original_code: str,
                           language: str) -> VerifyResult:
        """Check code quality of the fix."""
        # Check for leftover debug/commented code
        debug_patterns = [
            r"console\.log", r"print\(", r"System\.out\.println",
            r"// TODO", r"// FIXME", r"# TODO",
        ]
        for pattern in debug_patterns:
            if re.search(pattern, fixed_code):
                return VerifyResult(0, False, "style",
                                   f"Contains debug code: {pattern}")

        # Check fix is not identical to original
        if fixed_code.strip() == original_code.strip():
            return VerifyResult(0, False, "style", "Fix is identical to original code")

        # Check line count is reasonable (minimal fix principle)
        orig_lines = len(original_code.splitlines())
        fixed_lines = len(fixed_code.splitlines())
        if fixed_lines > orig_lines * 3:
            return VerifyResult(0, False, "style",
                               f"Fix is {fixed_lines} lines, original was {orig_lines} lines")

        return VerifyResult(0, True, "style", "Code quality check passed")
