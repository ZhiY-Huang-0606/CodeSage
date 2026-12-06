#!/usr/bin/env python3
"""Build the CodeSage security knowledge base."""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description="Build CodeSage security knowledge base"
    )
    parser.add_argument("--force", action="store_true", help="Force rebuild")
    args = parser.parse_args()

    from codesage.knowledge import build_knowledge_base, CWE_KNOWLEDGE, OWASP_TOP10

    logger.info("Building security knowledge base...")
    logger.info("  CWE entries: %d", len(CWE_KNOWLEDGE))
    logger.info("  OWASP Top 10 entries: %d", len(OWASP_TOP10))

    kb = build_knowledge_base(force_rebuild=args.force)
    logger.info("Knowledge base built successfully with %d documents.", kb.count())


if __name__ == "__main__":
    main()
