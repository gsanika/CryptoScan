"""
pipeline.py — Hour 8-10 module

Walks an entire repo directory, runs detect_file() on every supported
file, and assembles the final findings JSON in the exact shape expected
by the API/backend.

Unsupported files are recorded as skipped instead of silently dropped
or generating fake findings.
"""

import os
import uuid

from scanner.detector import detect_file
from scanner.extractor import SUPPORTED_LANGUAGES


IGNORE_DIRS = {
    ".git",
    "node_modules",
    "venv",
    "__pycache__",
    ".venv",
    "dist",
    "build",
}


def scan_repo(repo_path: str, scan_id: str = None) -> dict:
    """
    Scan an entire repository.

    Args:
        repo_path: Path to repository to scan.
        scan_id: Optional scan ID.

    Returns:
        {
            "scanId": str,
            "status": str,
            "filesScanned": int,
            "filesSkipped": list,
            "findings": list
        }
    """

    scan_id = scan_id or str(uuid.uuid4())

    findings = []
    scanned_files = []
    skipped_files = []

    # ---------------------------------------------------------
    # Validate repository
    # ---------------------------------------------------------

    if not os.path.exists(repo_path):
        return {
            "scanId": scan_id,
            "status": "failed",
            "filesScanned": 0,
            "filesSkipped": [
                {
                    "file": repo_path,
                    "reason": "repository path does not exist",
                }
            ],
            "findings": [],
        }

    if not os.path.isdir(repo_path):
        return {
            "scanId": scan_id,
            "status": "failed",
            "filesScanned": 0,
            "filesSkipped": [
                {
                    "file": repo_path,
                    "reason": "repository path is not a directory",
                }
            ],
            "findings": [],
        }

    # ---------------------------------------------------------
    # Walk repository
    # ---------------------------------------------------------

    for root, dirs, files in os.walk(repo_path):

        # Prevent os.walk from entering ignored directories
        dirs[:] = [
            d for d in dirs
            if d not in IGNORE_DIRS
        ]

        for fname in files:

            full_path = os.path.join(root, fname)

            # Store relative path in final JSON
            rel_path = os.path.relpath(
                full_path,
                repo_path
            )

            # -------------------------------------------------
            # Determine extension
            # -------------------------------------------------

            if "." in fname:
                ext = "." + fname.rsplit(".", 1)[-1].lower()
            else:
                ext = ""

            # -------------------------------------------------
            # Unsupported file
            # -------------------------------------------------

            if ext not in SUPPORTED_LANGUAGES:

                skipped_files.append({
                    "file": rel_path,
                    "reason": (
                        f"unsupported extension "
                        f"{ext or '<none>'}"
                    ),
                })

                continue

            # -------------------------------------------------
            # Detect file
            # -------------------------------------------------

            try:
                file_findings = detect_file(full_path)

            except Exception as e:

                # Important:
                # Never fabricate a finding when parsing fails.
                skipped_files.append({
                    "file": rel_path,
                    "reason": f"parse error: {str(e)}",
                })

                continue

            # File successfully processed
            scanned_files.append(rel_path)

            # -------------------------------------------------
            # Convert findings
            # -------------------------------------------------

            for finding in file_findings:

                finding_data = finding.to_dict()

                # Never expose absolute local paths
                finding_data["file"] = rel_path

                # Generate finding ID
                finding_data["id"] = (
                    f"f{len(findings) + 1}"
                )

                findings.append(finding_data)

    # ---------------------------------------------------------
    # Final response
    # ---------------------------------------------------------

    return {
        "scanId": scan_id,
        "status": "complete",
        "filesScanned": len(scanned_files),
        "filesSkipped": skipped_files,
        "findings": findings,
    }


# -------------------------------------------------------------
# CLI execution
# -------------------------------------------------------------

if __name__ == "__main__":

    import json
    import sys

    # Example:
    #
    # python -m scanner.pipeline tests/sample_repo
    #
    # OR:
    #
    # python -m scanner.pipeline path/to/repository

    repo = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "tests/sample_repo"
    )

    result = scan_repo(repo)

    print(
        json.dumps(
            result,
            indent=2
        )
    )