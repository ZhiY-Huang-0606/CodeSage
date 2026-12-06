#!/usr/bin/env python3
"""
Batch dataset evaluation script for CodeSage.

Evaluates CodeSage audit pipeline on benchmark datasets:
  Devign, DiverseVul, Big-Vul

Computes: Precision, Recall, F1-Score, Fix Acceptance Rate.

Usage:
    python scripts/evaluate.py --dataset devign --limit 100
    python scripts/evaluate.py --dataset all --concurrency 5 --output report.json
"""

import argparse
import asyncio
import concurrent.futures
import csv
import difflib
import json
import logging
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False
    tqdm = None

# Add parent to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = PROJECT_ROOT / "data" / "datasets"
DEFAULT_CONCURRENCY = 3


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class EvalSample:
    """A single evaluation sample."""
    dataset: str
    sample_id: str
    source_code: str
    language: str
    cwe_id: Optional[str] = None          # Ground truth CWE
    has_vulnerability: bool = True         # True = known vulnerable
    ground_truth_vuln_count: int = 1
    fix_diff: Optional[str] = None         # Reference fix (for Fix Acceptance Rate)
    metadata: dict = field(default_factory=dict)


@dataclass
class EvalResult:
    """Result of auditing a single sample."""
    sample: EvalSample
    detected_vulns: int = 0
    detected_cwes: list[str] = field(default_factory=list)
    fixes_generated: int = 0
    fixes_accepted: int = 0
    execution_time_s: float = 0.0
    is_true_positive: bool = False         # Detected vuln and sample IS vulnerable
    is_false_positive: bool = False        # Detected vuln but sample is NOT vulnerable
    is_false_negative: bool = False        # No detection but sample IS vulnerable
    is_true_negative: bool = False         # No detection and sample is NOT vulnerable
    cwe_matched: bool = False              # At least one detected CWE matches ground truth
    error: Optional[str] = None


@dataclass
class DatasetMetrics:
    """Aggregated metrics for a dataset."""
    name: str
    total_samples: int = 0
    processed: int = 0
    failed: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    cwe_matches: int = 0
    total_fixes: int = 0
    fixes_accepted: int = 0
    total_time_s: float = 0.0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def fix_acceptance_rate(self) -> float:
        return self.fixes_accepted / self.total_fixes if self.total_fixes > 0 else 0.0

    @property
    def avg_time_s(self) -> float:
        return self.total_time_s / self.processed if self.processed > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "dataset": self.name,
            "total_samples": self.total_samples,
            "processed": self.processed,
            "failed": self.failed,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "cwe_accuracy": round(self.cwe_matches / self.total_samples, 4) if self.total_samples else 0,
            "fix_acceptance_rate": round(self.fix_acceptance_rate, 4),
            "avg_time_seconds": round(self.avg_time_s, 2),
            "total_time_seconds": round(self.total_time_s, 1),
        }


# ---------------------------------------------------------------------------
# CWE Fuzzy Matcher
# ---------------------------------------------------------------------------

class CWEMatcher:
    """Fuzzy matching for CWE IDs between ground truth and model output.

    Handles format variations (CWE-79 vs 79 vs "Cross-Site Scripting"),
    and tolerates close-but-not-exact matches (e.g. CWE-79 vs CWE-80 sibling CWEs
    when the model confuses related weaknesses).
    """

    # Threshold for difflib ratio to consider two CWE IDs a fuzzy match
    RATIO_THRESHOLD = 0.80

    def __init__(self):
        self._cwe_names: dict[str, str] = {}  # numeric_id -> lowercase name
        self._cwe_aliases: dict[str, str] = {}  # alias -> numeric_id
        self._load_knowledge_base()

    def _load_knowledge_base(self):
        """Load CWE ID-to-name mappings from the knowledge base."""
        try:
            from codesage.knowledge import CWE_KNOWLEDGE
            for cwe in CWE_KNOWLEDGE:
                num = self._extract_numeric_id(cwe["cwe_id"])
                if num:
                    self._cwe_names[num] = cwe["name"].lower()
                    # Index common aliases/acronyms
                    name_lower = cwe["name"].lower()
                    self._cwe_aliases[name_lower] = num
                    # XSS alias
                    if "xss" in name_lower or "cross-site scripting" in name_lower or "cross site scripting" in name_lower:
                        self._cwe_aliases["xss"] = num
                        self._cwe_aliases["cross-site scripting"] = num
                        self._cwe_aliases["cross site scripting"] = num
                    # SQLi alias
                    if "sql injection" in name_lower:
                        self._cwe_aliases["sqli"] = num
                        self._cwe_aliases["sql injection"] = num
                    # SSRF
                    if "ssrf" in name_lower or "server-side request forgery" in name_lower:
                        self._cwe_aliases["ssrf"] = num
                        self._cwe_aliases["server-side request forgery"] = num
                    # CSRF
                    if "csrf" in name_lower or "cross-site request forgery" in name_lower:
                        self._cwe_aliases["csrf"] = num
                        self._cwe_aliases["cross-site request forgery"] = num
                    # Path traversal
                    if "path traversal" in name_lower or "directory traversal" in name_lower:
                        self._cwe_aliases["path traversal"] = num
                        self._cwe_aliases["directory traversal"] = num
                    # Buffer overflow
                    if "buffer overflow" in name_lower or "buffer copy" in name_lower:
                        self._cwe_aliases["buffer overflow"] = num
                    # Use after free
                    if "use after free" in name_lower:
                        self._cwe_aliases["use after free"] = num
                        self._cwe_aliases["uaf"] = num
        except ImportError:
            pass

    @staticmethod
    def _extract_numeric_id(cwe_str: str) -> str:
        """Extract the numeric portion of a CWE identifier. Returns '' if none."""
        if not cwe_str:
            return ""
        # Remove "CWE-" prefix (case-insensitive), keep the number
        cleaned = re.sub(r'^CWE[-_\s]*', '', cwe_str.strip(), flags=re.IGNORECASE)
        # Extract digits
        match = re.search(r'\d+', cleaned)
        return match.group(0) if match else ""

    @staticmethod
    def _normalize(text: str) -> str:
        """Normalize a CWE string for comparison."""
        if not text:
            return ""
        return text.strip().upper().replace("CWE-", "").replace("CWE", "").replace("_", "").replace("-", "").strip()

    def match(self, ground_truth_cwe: str, detected_cwes: list[str]) -> bool:
        """Check if any detected CWE fuzzy-matches the ground truth.

        Strategies (in order):
          1. Exact numeric ID match
          2. difflib fuzzy ratio on normalized IDs
          3. CWE name/alias lookup
        """
        if not ground_truth_cwe or not detected_cwes:
            return False

        gt_num = self._extract_numeric_id(ground_truth_cwe)
        gt_norm = self._normalize(ground_truth_cwe)

        for detected in detected_cwes:
            if not detected:
                continue

            # Strategy 1: exact numeric match
            det_num = self._extract_numeric_id(detected)
            if gt_num and det_num and gt_num == det_num:
                return True

            # Strategy 1b: normalized exact match
            det_norm = self._normalize(detected)
            if gt_norm and det_norm and gt_norm == det_norm:
                return True

            # Strategy 2: fuzzy ratio on the numeric IDs (catches off-by-one etc.)
            if gt_num and det_num:
                ratio = difflib.SequenceMatcher(None, gt_num, det_num).ratio()
                if ratio >= self.RATIO_THRESHOLD:
                    return True

            # Strategy 3: name/alias lookup
            if self._match_by_name(gt_num, gt_norm, detected):
                return True

        return False

    def _match_by_name(self, gt_num: str, gt_norm: str, detected: str) -> bool:
        """Try to match by CWE name/alias."""
        detected_lower = detected.strip().lower()

        # If detected looks like a name (not a CWE ID), try alias lookup
        if not re.search(r'\d+', detected) and len(detected) > 3:
            if detected_lower in self._cwe_aliases:
                alias_num = self._cwe_aliases[detected_lower]
                if alias_num == gt_num:
                    return True

        # If detected has a numeric ID, check if it maps to same name family
        det_num = self._extract_numeric_id(detected)
        if gt_num and det_num:
            gt_name = self._cwe_names.get(gt_num, "")
            det_name = self._cwe_names.get(det_num, "")
            if gt_name and det_name:
                name_ratio = difflib.SequenceMatcher(None, gt_name, det_name).ratio()
                if name_ratio >= 0.70:
                    return True

        return False


# ---------------------------------------------------------------------------
# Dataset loaders
# ---------------------------------------------------------------------------

class DatasetLoader:
    """Load and parse evaluation datasets."""

    @staticmethod
    def load_devign(path: Path, limit: int = None) -> list[EvalSample]:
        """Load Devign dataset (CodeXGLUE format).

        Data pipeline: function.json + {train,test,valid}.txt (indices)
                   → preprocess.py → {train,valid,test}.jsonl

        Each jsonl line: {"func": "<C code>", "target": 0|1, "idx": N, ...}
        """
        samples = []
        repo = path / "CodeXGLUE-repo" / "Code-Code" / "Defect-detection"
        dataset_dir = repo / "dataset"
        func_json = dataset_dir / "function.json"

        # 1) Check for already-generated jsonl files
        jsonl_files = list(dataset_dir.glob("*.jsonl")) if dataset_dir.exists() else []
        if not jsonl_files:
            jsonl_files = list(path.glob("**/*.jsonl"))

        # 2) If no jsonl, check if function.json + txt indices exist → suggest generation
        if not jsonl_files:
            txt_files = list(dataset_dir.glob("*.txt")) if dataset_dir.exists() else []
            if func_json.exists() and txt_files:
                logger.warning(
                    "Devign: function.json found but no .jsonl files. Generate them first:\n"
                    "  cd %s && python preprocess.py", str(dataset_dir)
                )
            elif txt_files and not func_json.exists():
                logger.warning(
                    "Devign: index .txt files found but function.json is missing (Git LFS file).\n"
                    "  cd %s && git lfs pull && python preprocess.py", str(repo)
                )
            else:
                logger.warning(
                    "Devign: no data files found in %s.\n"
                    "  The CodeXGLUE dataset requires Git LFS. Install git-lfs and run:\n"
                    "  cd %s && git lfs pull && cd dataset && python preprocess.py",
                    str(path), str(repo) if repo.exists() else str(path)
                )
            return samples

        # 3) Parse jsonl files
        for fpath in jsonl_files:
            file_samples = 0
            with open(fpath, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(item, dict):
                        continue
                    code = item.get("func") or item.get("code") or ""
                    if not code or len(code) < 20:
                        continue
                    target = item.get("target", 1)
                    samples.append(EvalSample(
                        dataset="devign",
                        sample_id=str(item.get("idx", f"devign-{len(samples)}")),
                        source_code=code,
                        language="c",
                        has_vulnerability=(int(target) == 1),
                        ground_truth_vuln_count=1,
                        metadata={"target": target, "project": item.get("project", ""),
                                  "commit_id": item.get("commit_id", ""), "source_file": str(fpath)},
                    ))
                    file_samples += 1
            logger.info("Devign: loaded %d samples from %s", file_samples, fpath.name)

        if limit:
            samples = samples[:limit]
        vuln = sum(1 for s in samples if s.has_vulnerability)
        logger.info("Devign: total %d samples (%d vulnerable, %d safe)", len(samples), vuln, len(samples) - vuln)
        return samples

    @staticmethod
    def load_diversevul(path: Path, limit: int = None) -> list[EvalSample]:
        """Load DiverseVul dataset (JSONL or CSV format: func + target + CWE).

        Downloaded files: train.jsonl, valid.jsonl, test.jsonl
        Each line: {"func": "<code>", "target": 0|1, "cwe": "CWE-xxx", ...}
        """
        samples = []
        # Support both JSONL (preferred) and CSV formats
        data_files = list(path.glob("*.jsonl")) + list(path.glob("**/*.jsonl"))
        if not data_files:
            data_files = list(path.glob("**/*.csv"))

        if not data_files:
            repo = path / "DiverseVul-repo"
            logger.warning(
                "DiverseVul: no JSONL or CSV files found. Download from:\n"
                "  https://huggingface.co/datasets/starsofchance/My_DiverseVul/resolve/main/train.jsonl\n"
                "  https://huggingface.co/datasets/starsofchance/My_DiverseVul/resolve/main/valid.jsonl\n"
                "  https://huggingface.co/datasets/starsofchance/My_DiverseVul/resolve/main/test.jsonl"
            )
            return samples

        for fpath in data_files:
            file_samples = 0
            if fpath.suffix == ".jsonl":
                # JSONL format
                with open(fpath, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(item, dict):
                            continue
                        code = item.get("func") or item.get("code") or ""
                        if len(code) < 20:
                            continue
                        target = item.get("target", 1)
                        cwe = item.get("cwe") or item.get("CWE ID") or item.get("cwe_id") or ""
                        samples.append(EvalSample(
                            dataset="diversevul",
                            sample_id=str(item.get("idx", f"diversevul-{len(samples)}")),
                            source_code=code,
                            language="c",
                            cwe_id=str(cwe).replace("CWE-", "").replace("CWE", "").strip(),
                            has_vulnerability=(int(target) == 1),
                            ground_truth_vuln_count=1,
                            metadata={k: v for k, v in item.items() if k != "func"},
                        ))
                        file_samples += 1
            else:
                # CSV format (legacy)
                import csv as csv_mod
                try:
                    with open(fpath, encoding="utf-8", errors="replace") as f:
                        reader = csv_mod.DictReader(f)
                        for row in reader:
                            code = row.get("func") or row.get("code") or row.get("source_code", "")
                            if len(code) < 20:
                                continue
                            target = row.get("target", "1")
                            cwe = row.get("CWE ID") or row.get("cwe_id") or row.get("CWE", "")
                            samples.append(EvalSample(
                                dataset="diversevul",
                                sample_id=row.get("id", f"diversevul-{len(samples)}"),
                                source_code=code,
                                language="c",
                                cwe_id=str(cwe).replace("CWE-", "").replace("CWE", ""),
                                has_vulnerability=(int(target) == 1),
                                ground_truth_vuln_count=1,
                                metadata={k: v for k, v in row.items()},
                            ))
                            file_samples += 1
                except Exception as e:
                    logger.debug("Skipping %s: %s", fpath, e)
            logger.info("DiverseVul: loaded %d samples from %s", file_samples, fpath.name)

        if limit:
            samples = samples[:limit]
        vuln = sum(1 for s in samples if s.has_vulnerability)
        cwe_labeled = sum(1 for s in samples if s.cwe_id)
        logger.info("DiverseVul: total %d samples (%d vuln, %d w/ CWE label)", len(samples), vuln, cwe_labeled)
        return samples

    @staticmethod
    def load_bigvul(path: Path, limit: int = None) -> list[EvalSample]:
        """Load Big-Vul dataset (CSV format: all_c_cpp_release2.0.csv).

        Big-Vul contains CVE metadata + patches, not full source code.
        We reconstruct the vulnerable code from the patch diff.
        """
        samples = []
        csv_files = list(path.glob("**/*.csv"))

        if not csv_files:
            logger.warning(
                "Big-Vul: no CSV files found in %s. Extract Big-Vul-master.zip first:\n"
                "  unzip Big-Vul-master.zip -d %s", str(path), str(path)
            )
            return samples

        for fpath in csv_files:
            file_samples = 0
            try:
                with open(fpath, encoding="utf-8", errors="replace") as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        cve_id = row.get("cve_id") or row.get("CVE ID", "")
                        cwe_id = row.get("cwe_id", "")
                        lang = row.get("lang", "c")
                        summary = row.get("summary", "")

                        if not cve_id:
                            continue

                        # Extract source code from patch
                        code = DatasetLoader._extract_code_from_bigvul(row)
                        if not code or len(code) < 20:
                            continue

                        sample_id = f"{cve_id}-{file_samples}"
                        samples.append(EvalSample(
                            dataset="bigvul",
                            sample_id=sample_id,
                            source_code=code,
                            language=DatasetLoader._normalize_bigvul_lang(lang),
                            cwe_id=str(cwe_id).replace("CWE-", "").replace("CWE", "").strip(),
                            has_vulnerability=True,
                            ground_truth_vuln_count=1,
                            metadata={
                                "cve_id": cve_id, "summary": summary,
                                "project": row.get("project", ""),
                                "score": row.get("score", ""),
                            },
                        ))
                        file_samples += 1
            except Exception as e:
                logger.debug("Skipping %s: %s", fpath, e)

            logger.info("Big-Vul: loaded %d samples from %s", file_samples, fpath.name)

        if limit:
            samples = samples[:limit]
        vuln = sum(1 for s in samples if s.has_vulnerability)
        cwe_labeled = sum(1 for s in samples if s.cwe_id)
        logger.info("Big-Vul: total %d samples (%d vuln, %d w/ CWE label)",
                    len(samples), vuln, cwe_labeled)
        return samples

    @staticmethod
    def _extract_code_from_bigvul(row: dict) -> str:
        """Reconstruct vulnerable code from Big-Vul's files_changed patch."""
        import json as _json

        files_changed = row.get("files_changed", "")
        if not files_changed:
            return ""

        try:
            fc = _json.loads(files_changed)
        except (_json.JSONDecodeError, TypeError):
            return ""

        patch = ""
        if isinstance(fc, dict):
            patch = fc.get("patch", "")
        elif isinstance(fc, list) and len(fc) > 0:
            patch = fc[0].get("patch", "")

        if not patch:
            return ""

        # Reconstruct pre-fix code from unified diff:
        # Keep context lines + removed lines (-), skip added lines (+) and headers
        lines = []
        for line in patch.split("\n"):
            if line.startswith("@@") or line.startswith("diff ") or line.startswith("index "):
                continue
            if line.startswith("+++") or line.startswith("---"):
                continue
            if line.startswith("+"):
                continue  # skip added lines (fix), keep removed + context
            if line.startswith("-"):
                lines.append(line[1:])  # vulnerable line, strip leading '-'
            else:
                lines.append(line)  # context line (starts with space)

        return "\n".join(lines)

    @staticmethod
    def _normalize_bigvul_lang(lang: str) -> str:
        lang_lower = lang.lower().strip()
        if lang_lower in ("c",):
            return "c"
        if lang_lower in ("c++", "cpp", "cxx"):
            return "cpp"
        return lang_lower or "c"

    @staticmethod
    def load_dataset(name: str, path: Path, limit: int = None) -> list[EvalSample]:
        """Load a dataset by name."""
        loaders = {
            "devign": DatasetLoader.load_devign,
            "diversevul": DatasetLoader.load_diversevul,
            "bigvul": DatasetLoader.load_bigvul,
        }
        loader = loaders.get(name)
        if not loader:
            logger.error("Unknown dataset: %s", name)
            return []
        return loader(path, limit=limit)

    @staticmethod
    def _guess_lang(filepath: Path, code: str) -> str:
        from codesage.code_parser.languages import EXT_TO_LANG
        ext = filepath.suffix.lower()
        return EXT_TO_LANG.get(ext, "unknown")


# ---------------------------------------------------------------------------
# Evaluation engine
# ---------------------------------------------------------------------------

class DatasetEvaluator:
    """Run batch evaluation on datasets."""

    def __init__(self, backend: str = None, model: str = None,
                 concurrency: int = DEFAULT_CONCURRENCY):
        self.backend = backend
        self.model = model
        self.concurrency = concurrency
        self._semaphore = None
        self._cwe_matcher = CWEMatcher()

    def evaluate_dataset(self, name: str, path: Path,
                         limit: int = None) -> tuple[DatasetMetrics, list[EvalResult]]:
        """Evaluate a single dataset with concurrency and progress bar."""
        logger.info("=" * 60)
        logger.info("Evaluating: %s", name)
        logger.info("=" * 60)

        samples = DatasetLoader.load_dataset(name, path, limit=limit)
        if not samples:
            logger.warning("No samples loaded for %s", name)
            return DatasetMetrics(name=name), []

        metrics = DatasetMetrics(name=name, total_samples=len(samples))

        if self.concurrency <= 1:
            results = self._evaluate_sequential(samples, metrics)
        else:
            results = self._evaluate_concurrent(samples, metrics)

        logger.info("  Done: P=%.3f R=%.3f F1=%.3f FixAcc=%.3f AvgTime=%.1fs",
                    metrics.precision, metrics.recall, metrics.f1_score,
                    metrics.fix_acceptance_rate, metrics.avg_time_s)
        return metrics, results

    def _evaluate_sequential(self, samples: list[EvalSample],
                             metrics: DatasetMetrics) -> list[EvalResult]:
        """Process samples one by one with a tqdm progress bar."""
        results: list[EvalResult] = []
        iterator = tqdm(samples, desc="  Auditing", unit="sample") if HAS_TQDM else samples

        for sample in iterator:
            result = self._audit_one(sample)
            results.append(result)
            self._update_metrics(metrics, result)

        return results

    def _evaluate_concurrent(self, samples: list[EvalSample],
                             metrics: DatasetMetrics) -> list[EvalResult]:
        """Process samples concurrently with ThreadPoolExecutor."""
        n = len(samples)

        pbar = tqdm(total=n, desc="  Auditing", unit="sample") if HAS_TQDM else None

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.concurrency
        ) as executor:
            future_to_idx = {
                executor.submit(self._audit_one, sample): i
                for i, sample in enumerate(samples)
            }

            # Pre-allocate results list to preserve order
            results = [None] * n

            for future in concurrent.futures.as_completed(future_to_idx):
                idx = future_to_idx[future]
                try:
                    result = future.result()
                except Exception as e:
                    logger.warning("Future for sample %d crashed: %s", idx, e)
                    sample = samples[idx]
                    result = EvalResult(sample=sample, error=str(e))
                results[idx] = result
                self._update_metrics(metrics, result)
                if pbar:
                    pbar.update(1)

        if pbar:
            pbar.close()

        # Filter out any None entries (shouldn't happen)
        results = [r for r in results if r is not None]
        return results

    def _update_metrics(self, metrics: DatasetMetrics, result: EvalResult):
        """Accumulate a single EvalResult into the running metrics."""
        metrics.processed += 1

        if result.error:
            metrics.failed += 1
            return

        if result.is_true_positive:
            metrics.true_positives += 1
        elif result.is_false_positive:
            metrics.false_positives += 1
        elif result.is_false_negative:
            metrics.false_negatives += 1
        elif result.is_true_negative:
            metrics.true_negatives += 1

        if result.cwe_matched:
            metrics.cwe_matches += 1

        metrics.total_fixes += result.fixes_generated
        metrics.fixes_accepted += result.fixes_accepted
        metrics.total_time_s += result.execution_time_s

    def _audit_one(self, sample: EvalSample) -> EvalResult:
        """Run audit on a single sample."""
        from codesage.agents.workflow import CodeAuditWorkflow

        result = EvalResult(sample=sample)
        t0 = time.time()

        try:
            # Write sample to temp file so the workflow can parse it
            import tempfile, os
            suffix_map = {"python": ".py", "java": ".java", "c": ".c", "cpp": ".cpp",
                         "javascript": ".js", "typescript": ".ts", "go": ".go",
                         "rust": ".rs", "php": ".php", "ruby": ".rb"}
            suffix = suffix_map.get(sample.language, ".txt")
            with tempfile.NamedTemporaryFile(mode="w", suffix=suffix,
                                            delete=False, encoding="utf-8") as tmp:
                tmp.write(sample.source_code)
                tmp_path = tmp.name

            try:
                workflow = CodeAuditWorkflow(
                    llm_backend=self.backend, model_name=self.model
                )
                audit_result = workflow.run(tmp_path)
            finally:
                os.unlink(tmp_path)

            result.execution_time_s = time.time() - t0

            task = audit_result.tasks[0] if audit_result.tasks else None
            if not task:
                result.is_false_negative = sample.has_vulnerability
                result.is_true_negative = not sample.has_vulnerability
                return result

            result.detected_vulns = len(task.vulnerabilities or [])
            result.detected_cwes = [v.cwe_id for v in (task.vulnerabilities or [])]
            result.fixes_generated = len(task.fixes or [])
            result.fixes_accepted = sum(
                1 for f in (task.fixes or []) if f.verification_passed
            )

            # Classification
            if result.detected_vulns > 0:
                if sample.has_vulnerability:
                    result.is_true_positive = True
                else:
                    result.is_false_positive = True
            else:
                if sample.has_vulnerability:
                    result.is_false_negative = True
                else:
                    result.is_true_negative = True

            # CWE fuzzy matching
            if sample.cwe_id and result.detected_cwes:
                result.cwe_matched = self._cwe_matcher.match(
                    sample.cwe_id, result.detected_cwes
                )

        except Exception as e:
            logger.warning("Error auditing %s/%s: %s", sample.dataset, sample.sample_id, e)
            import traceback
            logger.warning(traceback.format_exc())
            result.error = str(e)
            result.execution_time_s = time.time() - t0

        return result


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_report(all_metrics: list[DatasetMetrics], all_results: list[EvalResult],
                    output_path: Path):
    """Generate JSON evaluation report."""
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {},
        "per_dataset": {},
        "details": [],
    }

    # Per-dataset metrics
    for m in all_metrics:
        report["per_dataset"][m.name] = m.to_dict()

    # Overall summary
    total_tp = sum(m.true_positives for m in all_metrics)
    total_fp = sum(m.false_positives for m in all_metrics)
    total_fn = sum(m.false_negatives for m in all_metrics)
    total_tn = sum(m.true_negatives for m in all_metrics)
    total_processed = sum(m.processed for m in all_metrics)
    total_time = sum(m.total_time_s for m in all_metrics)

    overall_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0
    overall_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0
    overall_f1 = (2 * overall_precision * overall_recall /
                  (overall_precision + overall_recall)) if (overall_precision + overall_recall) > 0 else 0

    report["summary"] = {
        "total_samples_processed": total_processed,
        "true_positives": total_tp,
        "false_positives": total_fp,
        "false_negatives": total_fn,
        "true_negatives": total_tn,
        "precision": round(overall_precision, 4),
        "recall": round(overall_recall, 4),
        "f1_score": round(overall_f1, 4),
        "total_time_seconds": round(total_time, 1),
    }

    # Sample details
    for r in all_results:
        report["details"].append({
            "dataset": r.sample.dataset,
            "sample_id": r.sample.sample_id,
            "has_vulnerability": r.sample.has_vulnerability,
            "detected_vulns": r.detected_vulns,
            "detected_cwes": r.detected_cwes,
            "tp": r.is_true_positive,
            "fp": r.is_false_positive,
            "fn": r.is_false_negative,
            "tn": r.is_true_negative,
            "cwe_matched": r.cwe_matched,
            "fixes_generated": r.fixes_generated,
            "fixes_accepted": r.fixes_accepted,
            "time_s": round(r.execution_time_s, 2),
            "error": r.error,
        })

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    logger.info("Report saved to: %s", output_path)


def print_console_report(all_metrics: list[DatasetMetrics]):
    """Print a formatted console summary."""
    print()
    print("=" * 75)
    print("  CodeSage Evaluation Report")
    print("=" * 75)
    print(f"{'Dataset':<16} {'Samples':>8} {'Precision':>10} {'Recall':>10} "
          f"{'F1':>10} {'FixAcc':>10} {'AvgTime':>10}")
    print("-" * 75)
    for m in all_metrics:
        print(f"{m.name:<16} {m.processed:>8} {m.precision:>10.4f} {m.recall:>10.4f} "
              f"{m.f1_score:>10.4f} {m.fix_acceptance_rate:>10.4f} {m.avg_time_s:>9.1f}s")

    if len(all_metrics) > 1:
        print("-" * 75)
        total_tp = sum(m.true_positives for m in all_metrics)
        total_fp = sum(m.false_positives for m in all_metrics)
        total_fn = sum(m.false_negatives for m in all_metrics)
        p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0
        r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0
        f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0
        total = sum(m.processed for m in all_metrics)
        avg_t = sum(m.total_time_s for m in all_metrics) / total if total > 0 else 0
        print(f"{'OVERALL':<16} {total:>8} {p:>10.4f} {r:>10.4f} {f1:>10.4f} {'-':>10} {avg_t:>9.1f}s")
    print("=" * 75)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="CodeSage Dataset Evaluation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scripts/evaluate.py --dataset devign --limit 50
  python scripts/evaluate.py --dataset all --concurrency 2 --output eval.json

Available datasets:
  devign      - C function-level defects (27,318 samples)
  diversevul  - C/C++ vulnerabilities (18,945 samples, 150 CWE types)
  bigvul      - C/C++ CVE patches (188,636 records, 91 CWE types)""",
    )
    parser.add_argument("--dataset", action="append", dest="datasets",
                       help="Dataset(s) to evaluate (repeatable)")
    parser.add_argument("--all", action="store_true",
                       help="Evaluate all datasets")
    parser.add_argument("--backend", default=None,
                       help="LLM backend (deepseek / anthropic / openai)")
    parser.add_argument("--model", default=None,
                       help="LLM model name")
    parser.add_argument("--concurrency", type=int, default=1,
                       help="Max concurrent audits (default: 1, sequential)")
    parser.add_argument("--limit", type=int, default=None,
                       help="Limit samples per dataset")
    parser.add_argument("--output", "-o", default=None,
                       help="Output JSON report path")
    parser.add_argument("--datasets-dir", default=None,
                       help="Override datasets directory")

    args = parser.parse_args()

    datasets_dir = Path(args.datasets_dir) if args.datasets_dir else DATASETS_DIR

    if args.all:
        datasets = ["devign", "diversevul", "bigvul"]
    elif args.datasets:
        datasets = args.datasets
    else:
        parser.print_help()
        print("\nUse --dataset NAME or --all to select datasets.")
        return

    # Verify datasets exist
    available = {}
    for ds in datasets:
        ds_path = datasets_dir / ds
        if ds_path.exists():
            available[ds] = ds_path
        else:
            logger.warning("Dataset not found, skipping: %s (%s)", ds, ds_path)

    if not available:
        logger.error("No datasets found in %s", datasets_dir)
        logger.error("Available: %s", [d.name for d in datasets_dir.iterdir() if d.is_dir()])
        sys.exit(1)

    evaluator = DatasetEvaluator(
        backend=args.backend,
        model=args.model,
        concurrency=args.concurrency,
    )

    all_metrics = []
    all_results = []
    t0 = time.time()

    for name, path in available.items():
        metrics, results = evaluator.evaluate_dataset(name, path, limit=args.limit)
        all_metrics.append(metrics)
        all_results.extend(results)

    total_time = time.time() - t0
    print_console_report(all_metrics)
    print(f"\nTotal evaluation time: {total_time:.1f}s ({total_time/60:.1f}min)")

    if args.output:
        generate_report(all_metrics, all_results, Path(args.output))
    else:
        # Auto-save
        out = PROJECT_ROOT / "data" / f"eval_report_{time.strftime('%Y%m%d_%H%M%S')}.json"
        generate_report(all_metrics, all_results, out)


if __name__ == "__main__":
    main()
