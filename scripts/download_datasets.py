#!/usr/bin/env python3
"""
Dataset download script for CodeSage.

Downloads benchmark datasets for code security evaluation.

Usage:
    python scripts/download_datasets.py --all
    python scripts/download_datasets.py --dataset bigvul
"""

import argparse
import logging
import os
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Add parent to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATASETS_DIR = DATA_DIR / "datasets"


def ensure_dir(path: Path):
    path.mkdir(parents=True, exist_ok=True)


def download_bigvul():
    """
    Big-Vul Dataset
    ────────────────
   来源: GitHub (Microsoft Research)
   描述: 188,636 C/C++ functions from 348 open-source projects
         包含 11,823 个确认的漏洞，涵盖 91 个 CWE 类型
   URL: https://github.com/ZJU-FAST-Lab/Big-Vul

   下载方式:
   1. Git clone the repository
   2. 或者从 HuggingFace Datasets 加载
   """
    logger.info("=" * 60)
    logger.info("Downloading Big-Vul Dataset")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "bigvul"
    ensure_dir(output_dir)

    # Method 1: Try HuggingFace datasets (recommended)
    try:
        from datasets import load_dataset
        logger.info("Loading Big-Vul from HuggingFace datasets...")
        dataset = load_dataset("big-vul", trust_remote_code=True)

        # Save splits
        for split_name, split_data in dataset.items():
            output_path = output_dir / f"bigvul_{split_name}.jsonl"
            split_data.to_json(str(output_path))
            logger.info("  Saved %s split: %s (%d samples)", split_name, output_path, len(split_data))

        logger.info("Big-Vul downloaded successfully via HuggingFace!")
        return

    except Exception as e:
        logger.warning("HuggingFace method failed: %s", e)

    # Method 2: Clone from GitHub
    logger.info("Cloning Big-Vul from GitHub...")
    import subprocess

    repo_url = "https://github.com/ZJU-FAST-Lab/Big-Vul.git"
    clone_dir = output_dir / "Big-Vul-repo"

    if not clone_dir.exists():
        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            logger.error("Git clone failed: %s", result.stderr)
            logger.info("Manual download instructions:")
            logger.info("  1. Visit: %s", repo_url)
            logger.info("  2. Click 'Code' -> 'Download ZIP'")
            logger.info("  3. Extract to: %s", output_dir)
        else:
            logger.info("Big-Vul cloned to %s", clone_dir)
    else:
        logger.info("Big-Vul already cloned at %s", clone_dir)

    # Process data files
    data_file = clone_dir / "dataset" / "bigvul_data.csv"
    if data_file.exists():
        import shutil
        shutil.copy(data_file, output_dir / "bigvul_data.csv")
        logger.info("Copied data CSV to %s", output_dir)


def download_owasp_cheatsheets():
    """Download OWASP Cheat Sheet Series (optional reference material)."""
    logger.info("=" * 60)
    logger.info("Downloading OWASP Cheat Sheets")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "owasp-cheatsheets"
    ensure_dir(output_dir)

    repo_url = "https://github.com/OWASP/CheatSheetSeries.git"
    clone_dir = output_dir / "repo"

    if not clone_dir.exists():
        import subprocess
        subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
            capture_output=True, text=True,
        )
        logger.info("OWASP Cheat Sheets cloned to %s", clone_dir)
    else:
        logger.info("Already downloaded at %s", clone_dir)


def download_diversevul():
    """
    DiverseVul Dataset
    ------------------
    来源: GitHub (wagner-group)
    描述: 18,945 C/C++ vulnerabilities from 1,514 projects
          涵盖 150 个 CWE 类型，比 Big-Vul 更大更多样
    URL: https://github.com/wagner-group/DiverseVul
    """
    logger.info("=" * 60)
    logger.info("Downloading DiverseVul Dataset")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "diversevul"
    ensure_dir(output_dir)

    repo_url = "https://github.com/wagner-group/DiverseVul.git"
    clone_dir = output_dir / "DiverseVul-repo"

    if not clone_dir.exists():
        import subprocess
        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            logger.warning("Git clone failed: %s", result.stderr)
            logger.info("Manual: git clone %s %s", repo_url, clone_dir)
        else:
            logger.info("DiverseVul cloned to %s", clone_dir)
            csv_file = clone_dir / "data" / "diversevul.csv"
            if csv_file.exists():
                logger.info("Main data file: %s (%d bytes)", csv_file, csv_file.stat().st_size)
    else:
        logger.info("DiverseVul already cloned at %s", clone_dir)


def download_devign():
    """
    Devign Dataset
    --------------
    来源: HuggingFace / GitHub (Microsoft Research)
    描述: 27,318 C functions from Linux Kernel, QEMU, Wireshark, FFmpeg
          with function-level vulnerability labels
    URL: https://github.com/microsoft/CodeXGLUE/tree/main/Code-Code/Defect-detection
    """
    logger.info("=" * 60)
    logger.info("Downloading Devign Dataset")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "devign"
    ensure_dir(output_dir)

    try:
        from datasets import load_dataset
        logger.info("Loading Devign from HuggingFace...")
        dataset = load_dataset("Devign", trust_remote_code=True)

        for split_name, split_data in dataset.items():
            output_path = output_dir / f"devign_{split_name}.jsonl"
            split_data.to_json(str(output_path))
            logger.info("  Saved %s split: %s (%d samples)", split_name, output_path, len(split_data))

        logger.info("Devign downloaded successfully via HuggingFace!")
        return

    except Exception as e:
        logger.warning("HuggingFace method failed: %s", e)

    repo_url = "https://github.com/microsoft/CodeXGLUE.git"
    clone_dir = output_dir / "CodeXGLUE-repo"

    if not clone_dir.exists():
        import subprocess
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--filter=blob:none",
             "--sparse", repo_url, str(clone_dir)],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            subprocess.run(
                ["git", "-C", str(clone_dir), "sparse-checkout", "set",
                 "Code-Code/Defect-detection"],
                capture_output=True, text=True,
            )
            logger.info("Devign (CodeXGLUE) cloned to %s", clone_dir)
    else:
        logger.info("Devign already cloned at %s", clone_dir)


def download_juliet():
    """
    Juliet Test Suite for C/C++/Java
    --------------------------------
    来源: NIST SAMATE
    描述: 118 CWE types with paired "good" (safe) and "bad" (vulnerable) test cases
          支持 C、C++、Java 三种语言
    URL: https://samate.nist.gov/SARD/test-suites/112
    """
    logger.info("=" * 60)
    logger.info("Downloading Juliet Test Suite (NIST SARD)")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "juliet"
    ensure_dir(output_dir)

    # C/C++ version
    cpp_url = "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cpp-v1-3.zip"
    cpp_zip = output_dir / "juliet-cpp-v1.3.zip"

    if not (output_dir / "C").exists():
        try:
            import urllib.request
            logger.info("Downloading Juliet C/C++ (~180MB)...")
            urllib.request.urlretrieve(cpp_url, cpp_zip)
            logger.info("Downloaded to %s", cpp_zip)

            import zipfile
            logger.info("Extracting...")
            with zipfile.ZipFile(cpp_zip, "r") as z:
                z.extractall(output_dir)
            cpp_zip.unlink()
            logger.info("Juliet C/C++ extracted to %s", output_dir)

        except Exception as e:
            logger.error("Download failed: %s", e)
            logger.info("Manual: Visit https://samate.nist.gov/SARD/test-suites/112")
    else:
        logger.info("Juliet C/C++ already downloaded at %s", output_dir)

    # Java version
    java_url = "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip"
    java_zip = output_dir / "juliet-java-v1.3.zip"

    if not (output_dir / "Java").exists():
        try:
            import urllib.request
            logger.info("Downloading Juliet Java (~130MB)...")
            urllib.request.urlretrieve(java_url, java_zip)
            logger.info("Downloaded to %s", java_zip)

            import zipfile
            logger.info("Extracting...")
            with zipfile.ZipFile(java_zip, "r") as z:
                z.extractall(output_dir)
            java_zip.unlink()
            logger.info("Juliet Java extracted to %s", output_dir)

        except Exception as e:
            logger.error("Download failed: %s", e)
    else:
        logger.info("Juliet Java already downloaded at %s", output_dir)


def download_primevul():
    """
    PrimeVul Dataset
    ----------------
    来源: GitHub (primevul)
    描述: 7,015 C/C++ vulnerability functions with more precise
          function-level labeling than Big-Vul
    URL: https://github.com/primevul/primevul
    """
    logger.info("=" * 60)
    logger.info("Downloading PrimeVul Dataset")
    logger.info("=" * 60)

    output_dir = DATASETS_DIR / "primevul"
    ensure_dir(output_dir)

    try:
        from datasets import load_dataset
        logger.info("Loading PrimeVul from HuggingFace...")
        dataset = load_dataset("PrimeVul/PrimeVul", trust_remote_code=True)

        for split_name, split_data in dataset.items():
            output_path = output_dir / f"primevul_{split_name}.jsonl"
            split_data.to_json(str(output_path))
            logger.info("  Saved %s: %s (%d samples)", split_name, output_path, len(split_data))

        logger.info("PrimeVul downloaded successfully via HuggingFace!")
        return

    except Exception as e:
        logger.warning("HuggingFace method failed: %s", e)

    repo_url = "https://github.com/primevul/primevul.git"
    clone_dir = output_dir / "primevul-repo"

    if not clone_dir.exists():
        import subprocess
        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            logger.warning("Git clone failed: %s", result.stderr)
            logger.info("Manual: git clone %s %s", repo_url, clone_dir)
        else:
            logger.info("PrimeVul cloned to %s", clone_dir)
    else:
        logger.info("PrimeVul already cloned at %s", clone_dir)


def main():
    parser = argparse.ArgumentParser(
        description="Download CodeSage benchmark datasets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scripts/download_datasets.py --all          # Download all datasets
  python scripts/download_datasets.py --dataset bigvul
  python scripts/download_datasets.py --dataset diversevul --dataset juliet

Dataset Sources:
  Big-Vul:     https://github.com/ZJU-FAST-Lab/Big-Vul
  OWASP:       https://github.com/OWASP/CheatSheetSeries
  DiverseVul:  https://github.com/wagner-group/DiverseVul
  Devign:      https://huggingface.co/datasets/Devign
  Juliet:      https://samate.nist.gov/SARD/test-suites/112
  PrimeVul:    https://github.com/primevul/primevul
        """,
    )
    parser.add_argument("--all", action="store_true", help="Download all datasets")
    parser.add_argument("--dataset", action="append", dest="datasets",
                       choices=["bigvul", "owasp", "diversevul",
                                "devign", "juliet", "primevul"],
                       help="Specific dataset to download")
    parser.add_argument("--output-dir", default=None, help="Output directory")

    args = parser.parse_args()

    if args.output_dir:
        global DATASETS_DIR
        DATASETS_DIR = Path(args.output_dir)

    ensure_dir(DATASETS_DIR)
    logger.info("Datasets will be saved to: %s", DATASETS_DIR)

    datasets = args.datasets or []
    if args.all:
        datasets = ["bigvul", "owasp"]

    if not datasets:
        parser.print_help()
        print("\nUse --all to download all datasets, or --dataset to pick specific ones.")
        return

    for ds in datasets:
        if ds == "bigvul":
            download_bigvul()
        elif ds == "owasp":
            download_owasp_cheatsheets()
        elif ds == "diversevul":
            download_diversevul()
        elif ds == "devign":
            download_devign()
        elif ds == "juliet":
            download_juliet()
        elif ds == "primevul":
            download_primevul()

    logger.info("=" * 60)
    logger.info("All downloads complete!")
    logger.info("Files saved to: %s", DATASETS_DIR)
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
