"""
cbom.py

Generates a Cryptographic Bill of Materials from
the real findings produced by detector.py.

No crypto primitive is invented here.
Everything comes directly from scanner findings.

Also attaches real rule-based risk analysis.
"""

from collections import Counter
from risk_engine import analyze_cbom


def generate_cbom(findings):
    """
    Generate a structured CBOM from scanner findings.
    """

    components = []

    # --------------------------------------------------
    # Convert scanner findings -> CBOM components
    # --------------------------------------------------

    for finding in findings:

        component = {
            "type": "cryptographic-primitive",

            "name": finding.get(
                "primitive",
                "UNKNOWN"
            ),

            "algorithm": finding.get(
                "primitive",
                "UNKNOWN"
            ),

            "language": finding.get(
                "language"
            ),

            "file": finding.get(
                "file"
            ),

            "line": finding.get(
                "line"
            ),

            "purpose": finding.get(
                "purpose"
            ),

            "usageType": finding.get(
                "type"
            ),

            "keySize": finding.get(
                "key_size"
            ),

            "mode": finding.get(
                "mode"
            ),

            "classicallyBroken": finding.get(
                "classically_broken",
                False
            ),

            "rawCall": finding.get(
                "raw_call"
            ),
        }

        components.append(component)

    # --------------------------------------------------
    # Algorithm summary
    # --------------------------------------------------

    algorithm_counts = Counter(
        component["algorithm"]
        for component in components
    )

    # --------------------------------------------------
    # Broken crypto count
    # --------------------------------------------------

    broken_count = sum(
        1
        for component in components
        if component["classicallyBroken"]
    )

    # --------------------------------------------------
    # Initial review count
    # --------------------------------------------------

    review_count = sum(
        1
        for component in components
        if (
            component["algorithm"] == "UNKNOWN"
            or component["purpose"] in (
                None,
                "",
                "unknown"
            )
        )
    )

    # --------------------------------------------------
    # Create base CBOM
    # --------------------------------------------------

    cbom = {
        "bomFormat": "CycloneDX",

        "specVersion": "1.5",

        "serialNumber": (
            "urn:cryptoscan:cbom"
        ),

        "metadata": {
            "tool": "CryptoScan",

            "description": (
                "Cryptographic Bill of Materials "
                "generated from static analysis findings"
            )
        },

        "summary": {

            "totalCryptographicComponents": len(
                components
            ),

            "brokenCryptography": broken_count,

            "requiresReview": review_count,

            "algorithms": dict(
                algorithm_counts
            )
        },

        "components": components
    }

    # --------------------------------------------------
    # REAL RISK ANALYSIS
    # --------------------------------------------------

    risk_analysis = analyze_cbom(
        cbom
    )

    # Attach risk analysis to CBOM
    cbom["riskAnalysis"] = risk_analysis

    return cbom