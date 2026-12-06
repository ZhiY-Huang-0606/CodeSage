"""Auditor Agent — detects and classifies vulnerabilities using LLM + RAG."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

from codesage.agents.llm_client import LLMClient
from codesage.code_parser import FileAnalysis
from codesage.knowledge import get_retriever, CWE_KNOWLEDGE

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityReport:
    """Structured vulnerability report from the Auditor."""
    cwe_id: str
    cwe_name: str
    severity: str  # Critical, High, Medium, Low
    line_number: int
    file_path: str
    function_name: str
    description: str
    root_cause: str
    impact: str
    cvss_score: float = 0.0
    cvss_vector: str = ""
    code_snippet: str = ""
    rag_references: list[str] = field(default_factory=list)
    confidence: float = 0.5  # 0.0–1.0, how confident the model is this is a real vulnerability


AUDITOR_SYSTEM_PROMPT = """You are a senior application security engineer performing a code security audit.
Your task is to identify security vulnerabilities in the provided code with precision and depth.

## Instructions
1. Analyze the code carefully for security vulnerabilities (OWASP Top 10, CWE categories)
2. For each vulnerability found, provide a detailed structured report
3. Focus on real, exploitable vulnerabilities — not style issues or theoretical risks
4. Use the provided security knowledge references to ground your analysis
5. Be specific about line numbers, functions, and code patterns

## Output Format
Return a JSON array of vulnerability objects. Include a `confidence` score (0.0-1.0) for each:
```json
[
  {
    "cwe_id": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "Critical|High|Medium|Low",
    "line_number": 42,
    "function_name": "get_user",
    "description": "Detailed description of the vulnerability",
    "root_cause": "What caused this vulnerability",
    "impact": "What an attacker could achieve",
    "code_snippet": "The vulnerable code lines",
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "confidence": 0.95
  }
]
```

If no vulnerabilities are found, return an empty array: []
"""

class AuditorAgent:
    """Detects security vulnerabilities using LLM reasoning + RAG knowledge."""

    def __init__(self, backend: str = None, model: str = None):
        self.llm = LLMClient(backend=backend, model_name=model)
        self.retriever = get_retriever()

    def audit(self, task) -> list[VulnerabilityReport]:
        """Run security audit on a task's source code."""
        source = task.source_code
        language = task.language
        filepath = task.filepath

        # Step 1: Retrieve relevant security knowledge via RAG
        knowledge_context = self._retrieve_knowledge(source, language)

        # Step 2: Build the audit prompt with multi-granularity context
        prompt = self._build_audit_prompt(source, language, filepath, knowledge_context)

        # Step 3: Query LLM for vulnerability detection
        response = self.llm.chat(
            system_prompt=AUDITOR_SYSTEM_PROMPT,
            user_message=prompt,
            temperature=0.2,
            max_tokens=4096,
        )

        # Step 4: Parse structured output
        vulnerabilities = self._parse_response(response, filepath)

        # Step 5: Cross-reference with RAG knowledge
        vulnerabilities = self._enrich_with_knowledge(vulnerabilities)

        return vulnerabilities

    def _retrieve_knowledge(self, source: str, language: str) -> str:
        """Retrieve relevant CWE/CVE knowledge for the code."""
        # Build a query from key patterns in the source
        query_keywords = []

        sink_indicators = {
            "sql": ["execute", "executemany", "query", "SELECT", "INSERT", "UPDATE", "DELETE"],
            "xss": ["innerHTML", "document.write", "dangerouslySetInnerHTML"],
            "path_traversal": ["open(", "file(", "readFile", "os.path.join"],
            "command": ["system(", "exec(", "subprocess", "eval("],
            "deserialize": ["pickle", "yaml.load", "loads(", "unmarshal"],
            "auth": ["password", "token", "api_key", "secret", "credential"],
        }

        source_lower = source.lower()
        for category, indicators in sink_indicators.items():
            if any(ind.lower() in source_lower for ind in indicators):
                query_keywords.append(category)

        if not query_keywords:
            query_keywords = ["common vulnerabilities", "input validation", "authentication"]

        # Query RAG
        query = f"{' '.join(query_keywords)} {language} security vulnerability"
        try:
            results = self.retriever.retrieve(query, top_k=5)
            context_parts = []
            for r in results:
                context_parts.append(
                    f"[{r['metadata'].get('cwe_id', r['metadata'].get('type', 'REF'))}] "
                    f"{r['content'][:800]}"
                )
            return "\n\n".join(context_parts)
        except Exception as e:
            logger.warning("RAG retrieval failed: %s", e)
            return "No security knowledge references available."

    def _build_audit_prompt(self, source: str, language: str,
                            filepath: str, knowledge_context: str) -> str:
        """Build the full audit prompt with code and knowledge context."""
        # Truncate source if too long
        max_source_chars = 12000
        if len(source) > max_source_chars:
            source_display = source[:max_source_chars] + "\n... [truncated]"
        else:
            source_display = source

        prompt = f"""## File Information
- File: {filepath}
- Language: {language}
- Lines: {len(source.splitlines())}

## Security Knowledge References (from CWE/CVE database)
{knowledge_context}

## Source Code to Audit
```{language}
{source_display}
```

Please analyze this code for security vulnerabilities and return results in the specified JSON format.
"""
        return prompt

    def _parse_response(self, response: str,
                        filepath: str) -> list[VulnerabilityReport]:
        """Parse LLM response into structured VulnerabilityReports."""
        try:
            # Try to extract JSON from response
            data = self._extract_json(response)
            if isinstance(data, list):
                reports = []
                for item in data:
                    confidence = float(item.get("confidence", 0.5))
                    reports.append(VulnerabilityReport(
                        cwe_id=item.get("cwe_id", "CWE-unknown"),
                        cwe_name=item.get("cwe_name", "Unknown"),
                        severity=item.get("severity", "Medium"),
                        line_number=item.get("line_number", 0),
                        file_path=filepath,
                        function_name=item.get("function_name", "unknown"),
                        description=item.get("description", ""),
                        root_cause=item.get("root_cause", ""),
                        impact=item.get("impact", ""),
                        cvss_score=float(item.get("cvss_score", 0)),
                        cvss_vector=item.get("cvss_vector", ""),
                        code_snippet=item.get("code_snippet", ""),
                        confidence=confidence,
                    ))
                return reports
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logger.warning("Failed to parse auditor response: %s", e)

        return []

    def _extract_json(self, text: str):
        """Extract JSON from LLM response, handling markdown fences."""
        if "```json" in text:
            start = text.index("```json") + 7
            end = text.index("```", start)
            text = text[start:end]
        elif "```" in text:
            start = text.index("```") + 3
            end = text.index("```", start)
            text = text[start:end]
        return json.loads(text.strip())

    def _enrich_with_knowledge(self,
                                reports: list[VulnerabilityReport]) -> list[VulnerabilityReport]:
        """Cross-reference vulnerabilities with CWE knowledge base."""
        for report in reports:
            cwe_num = report.cwe_id.replace("CWE-", "")
            for cwe in CWE_KNOWLEDGE:
                if cwe["cwe_id"].replace("CWE-", "") == cwe_num:
                    if not report.cwe_name or report.cwe_name == "Unknown":
                        report.cwe_name = cwe["name"]
                    if not report.description:
                        report.description = cwe["description"]
                    break

            try:
                results = self.retriever.query_by_cwe(report.cwe_id, top_k=3)
                report.rag_references = [
                    r["metadata"].get("cwe_id", r["metadata"].get("name", "unknown"))
                    for r in results
                ]
            except Exception:
                pass

        return reports

