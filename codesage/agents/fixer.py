"""Fixer Agent — generates code patches for detected vulnerabilities."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

from codesage.agents.llm_client import LLMClient
from codesage.knowledge import get_retriever

logger = logging.getLogger(__name__)


@dataclass
class FixResult:
    """A generated fix/patch for a vulnerability."""
    vuln_cwe_id: str
    file_path: str
    function_name: str
    original_code: str
    fixed_code: str
    diff: str
    explanation: str
    fix_type: str  # minimal, rearchitect, configuration, dependency
    verification_passed: bool = False
    verification_message: str = ""


FIXER_SYSTEM_PROMPT = """You are a senior software engineer specializing in security fixes.
Your task is to generate minimal, correct patches for security vulnerabilities.

## Fix Principles (in priority order)
1. **Least Privilege Fix**: Make the smallest possible change that fixes the vulnerability
2. **No Breaking Changes**: The fix must not break existing functionality
3. **Follow Best Practices**: Use the language's recommended security patterns
4. **Complete Fix**: Address the root cause, not just the symptom
5. **Readable**: The fix should be clear and maintainable

## SQL Injection Fix Rules (CRITICAL)
When fixing SQL injection (CWE-89), you MUST use parameterized queries (prepared statements).
NEVER use string concatenation (+), f-strings, .format(), or % formatting to build SQL.
- Python sqlite3: Use ? placeholders: cursor.execute("SELECT * FROM t WHERE col = ?", (val,))
- Python psycopg2: Use %s placeholders: cursor.execute("SELECT * FROM t WHERE col = %s", (val,))
- Java: Use PreparedStatement: stmt = conn.prepareStatement("SELECT * FROM t WHERE col = ?")
- JavaScript: Use parameterized queries with the database driver's placeholder syntax
- If a safe alternative function already exists (e.g. get_user_safe), call it instead.

## Output Format
Return a JSON object with the fix:
```json
{
  "function_name": "affected_function",
  "original_code": "the vulnerable code snippet",
  "fixed_code": "the fixed code",
  "diff": "unified diff format showing the changes",
  "explanation": "Why this fix works and why it's the best approach",
  "fix_type": "minimal|rearchitect|configuration|dependency"
}
```
"""


class FixerAgent:
    """Generates security patches using LLM with RAG-enhanced context."""

    def __init__(self, backend: str = None, model: str = None):
        self.llm = LLMClient(backend=backend, model_name=model)
        self.retriever = get_retriever()

    def generate_fixes(self, task) -> list[FixResult]:
        """Generate fixes for all detected vulnerabilities in a task."""
        return self.generate_fixes_for_vulns(
            task.vulnerabilities, task.source_code, task.language
        )

    def generate_fixes_for_vulns(self, vulnerabilities: list,
                                 source_code: str, language: str) -> list[FixResult]:
        """Generate fixes for a specific list of vulnerabilities."""
        fixes = []

        for vuln in vulnerabilities:
            try:
                fix = self._generate_single_fix(vuln, source_code, language)
                fixes.append(fix)
            except Exception as e:
                logger.error("Failed to generate fix for %s: %s", vuln.cwe_id, e)
                fixes.append(FixResult(
                    vuln_cwe_id=vuln.cwe_id,
                    file_path=vuln.file_path,
                    function_name=vuln.function_name,
                    original_code=vuln.code_snippet,
                    fixed_code="",
                    diff="",
                    explanation=f"Fix generation failed: {e}",
                    fix_type="minimal",
                ))

        return fixes

    def _generate_single_fix(self, vuln, full_source: str,
                            language: str) -> FixResult:
        """Generate a fix for a single vulnerability."""
        # Retrieve fix patterns from RAG
        fix_knowledge = self._retrieve_fix_patterns(vuln, language)

        # Extract vulnerable context (surrounding code)
        lines = full_source.splitlines()
        start = max(0, vuln.line_number - 10)
        end = min(len(lines), vuln.line_number + 10)
        code_context = "\n".join(lines[start:end])
        line_offset = start + 1  # 1-indexed line number within context

        prompt = f"""## Vulnerability to Fix
- CWE: {vuln.cwe_id} - {vuln.cwe_name}
- Severity: {vuln.severity} (CVSS: {vuln.cvss_score})
- File: {vuln.file_path}
- Function: {vuln.function_name}
- Line: {vuln.line_number}

### Vulnerability Description
{vuln.description}

### Root Cause
{vuln.root_cause}

### Impact
{vuln.impact}

## Fix Knowledge References
{fix_knowledge}

## Code Context (lines {start + 1}-{end})
```{language}
{code_context}
```

## Instructions
Generate a minimal, secure fix for this vulnerability. The fix should:
1. Address the root cause completely
2. Not break any existing functionality
3. Follow {language} security best practices
4. Be as small and focused as possible

Return the fix in the specified JSON format with original_code showing only
the actual vulnerable lines and fixed_code showing the corrected version.
"""
        response = self.llm.chat(
            system_prompt=FIXER_SYSTEM_PROMPT,
            user_message=prompt,
            temperature=0.1,
            max_tokens=4096,
        )

        data = self._extract_json(response)

        return FixResult(
            vuln_cwe_id=vuln.cwe_id,
            file_path=vuln.file_path,
            function_name=data.get("function_name", vuln.function_name),
            original_code=data.get("original_code", vuln.code_snippet),
            fixed_code=data.get("fixed_code", ""),
            diff=data.get("diff", ""),
            explanation=data.get("explanation", ""),
            fix_type=data.get("fix_type", "minimal"),
        )

    def _retrieve_fix_patterns(self, vuln, language: str) -> str:
        """Retrieve known fix patterns from RAG knowledge base."""
        query = f"{vuln.cwe_id} fix patch {language} secure coding"
        try:
            results = self.retriever.retrieve(query, top_k=3)
            return "\n\n".join(r["content"][:600] for r in results)
        except Exception as e:
            logger.warning("Fix pattern retrieval failed: %s", e)
            return "No fix pattern references available."

    def _extract_json(self, text: str) -> dict:
        """Extract JSON from LLM response."""
        if "```json" in text:
            start = text.index("```json") + 7
            end = text.index("```", start)
            text = text[start:end]
        elif "```" in text:
            start = text.index("```") + 3
            end = text.index("```", start)
            text = text[start:end]
        return json.loads(text.strip())
