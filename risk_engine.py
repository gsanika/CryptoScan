"""
risk_engine.py

Real rule-based cryptographic risk analysis.

Risk is determined from actual scanner context:
- primitive
- purpose
- key size
- mode
- classically_broken

No random or fake vulnerability scores.
"""

# --------------------------------------------------
# Risk levels
# --------------------------------------------------

RISK_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def make_result(
    severity,
    score,
    reason,
    recommendation,
    migration=None,
):
    return {
        "severity": severity,
        "score": score,
        "reason": reason,
        "recommendation": recommendation,
        "migration": migration,
    }


# --------------------------------------------------
# Analyze one cryptographic component
# --------------------------------------------------

def analyze_component(component):

    primitive = (
        component.get("algorithm")
        or component.get("name")
        or ""
    ).upper()

    purpose = (
        component.get("purpose")
        or ""
    ).lower()

    key_size = component.get("keySize")
    mode = (
        component.get("mode")
        or ""
    ).upper()

    broken = component.get(
        "classicallyBroken",
        False
    )

    # ==================================================
    # MD5
    # ==================================================

    if primitive == "MD5":

        return make_result(
            "critical",
            100,
            "MD5 is cryptographically broken and "
            "should not be used for security-sensitive "
            "hashing.",
            "Replace MD5 with SHA-256 or SHA-3.",
            "SHA-256 / SHA-3"
        )

    # ==================================================
    # SHA1
    # ==================================================

    if primitive == "SHA1":

        return make_result(
            "critical",
            95,
            "SHA-1 is deprecated for security-sensitive "
            "cryptographic use because practical collision "
            "attacks exist.",
            "Replace SHA-1 with SHA-256 or SHA-3.",
            "SHA-256 / SHA-3"
        )

    # ==================================================
    # RSA
    # ==================================================

    if primitive == "RSA":

        # ----------------------------------------------
        # RSA-1024
        # ----------------------------------------------

        if key_size is not None and key_size < 2048:

            if purpose == "signature":

                return make_result(
                    "critical",
                    100,
                    "RSA key size is below the commonly "
                    "accepted 2048-bit security baseline "
                    "for modern deployments.",
                    "Replace the 1024-bit RSA signature key "
                    "with a stronger signature scheme.",
                    "RSA-3072/4096 or a suitable PQ signature"
                )

            if purpose in (
                "encryption",
                "key-generation",
            ):

                return make_result(
                    "critical",
                    100,
                    "RSA key size is below the commonly "
                    "accepted 2048-bit security baseline.",
                    "Replace the RSA-1024 key with a stronger "
                    "key or plan migration to a suitable "
                    "post-quantum mechanism.",
                    "RSA-3072/4096 or ML-KEM for encryption/key establishment"
                )

            return make_result(
                "critical",
                100,
                "RSA key size is below the commonly "
                "accepted 2048-bit security baseline.",
                "Upgrade the RSA key size.",
                "RSA-3072/4096"
            )

            # ----------------------------------------------
    # RSA-2048
    # ----------------------------------------------

    if key_size == 2048:

        if purpose == "signature":

            return make_result(
                "medium",
                55,
                "RSA-2048 is still widely deployed, "
                "but it is not post-quantum resistant.",
                "Keep under review and plan a "
                "post-quantum signature migration.",
                "ML-DSA or another approved PQ signature scheme"
            )

        if purpose == "encryption":

            return make_result(
                "medium",
                60,
                "RSA-2048 provides classical security "
                "but is vulnerable to future large-scale "
                "quantum attacks.",
                "Plan migration of RSA-based key establishment "
                "or encryption to a post-quantum mechanism.",
                "ML-KEM"
            )

        if purpose == "key-generation":

            return make_result(
                "medium",
                50,
                "RSA-2048 is a commonly deployed classical "
                "security level, but RSA is not post-quantum "
                "resistant.",
                "Identify the downstream use of the generated "
                "key and plan an appropriate post-quantum migration.",
                "ML-KEM for key establishment or ML-DSA for signatures"
            )

        return make_result(
            "medium",
            50,
            "RSA-2048 is not post-quantum resistant.",
            "Plan a post-quantum migration.",
            "Appropriate PQ cryptographic scheme"
        )
        # ----------------------------------------------
        # RSA > 2048
        # ----------------------------------------------

        if key_size and key_size > 2048:

            return make_result(
                "low",
                35,
                "RSA key size is above the 2048-bit baseline, "
                "but RSA remains vulnerable to future "
                "quantum attacks.",
                "Monitor and plan post-quantum migration.",
                "ML-KEM / ML-DSA depending on purpose"
            )

        # ----------------------------------------------
        # RSA without known key size
        # ----------------------------------------------

        return make_result(
            "medium",
            60,
            "RSA was detected but the key size could not "
            "be determined from the analyzed code.",
            "Review the actual RSA key configuration.",
            "Depends on actual usage"
        )

    # ==================================================
    # AES
    # ==================================================

    if primitive == "AES":

        # ----------------------------------------------
        # ECB
        # ----------------------------------------------

        if mode == "ECB":

            return make_result(
                "high",
                85,
                "AES-ECB does not provide semantic security "
                "for repeated plaintext blocks.",
                "Replace ECB with an authenticated encryption "
                "mode such as AES-GCM.",
                "AES-GCM"
            )

        # ----------------------------------------------
        # CBC
        # ----------------------------------------------

        if mode == "CBC":

            return make_result(
                "medium",
                65,
                "AES-CBC can be secure only when IV handling, "
                "padding, authentication and encryption "
                "composition are implemented correctly.",
                "Prefer an authenticated encryption mode.",
                "AES-GCM"
            )

        # ----------------------------------------------
        # AES without mode
        # ----------------------------------------------

        if not mode:

            return make_result(
                "medium",
                50,
                "AES was detected but the cipher mode could "
                "not be determined.",
                "Review the cipher configuration and prefer "
                "an authenticated encryption mode.",
                "AES-GCM"
            )

        # ----------------------------------------------
        # GCM
        # ----------------------------------------------

        if mode == "GCM":

            return make_result(
                "low",
                15,
                "AES-GCM is an authenticated encryption mode.",
                "Ensure nonce uniqueness and correct key management.",
                None
            )

        # ----------------------------------------------
        # Other modes
        # ----------------------------------------------

        return make_result(
            "low",
            30,
            f"AES mode {mode} was detected.",
            "Review mode configuration and key management.",
            "AES-GCM"
        )

    # ==================================================
    # DES / 3DES
    # ==================================================

    if primitive in ("DES", "3DES"):

        return make_result(
            "critical",
            100,
            "DES-family algorithms are obsolete "
            "for modern cryptographic protection.",
            "Replace with AES-GCM or another approved "
            "modern authenticated encryption scheme.",
            "AES-GCM"
        )

    # ==================================================
    # RC4
    # ==================================================

    if primitive == "RC4":

        return make_result(
            "critical",
            100,
            "RC4 has significant cryptographic weaknesses "
            "and is deprecated.",
            "Replace RC4 with a modern authenticated "
            "encryption scheme.",
            "AES-GCM or ChaCha20-Poly1305"
        )

    # ==================================================
    # PBKDF2
    # ==================================================

    if primitive == "PBKDF2":

        return make_result(
            "low",
            25,
            "PBKDF2 is an accepted password-based key "
            "derivation function when configured with a "
            "strong iteration count, salt and appropriate "
            "hash function.",
            "Verify iteration count, salt uniqueness and "
            "underlying hash configuration.",
            None
        )

    # ==================================================
    # SHA-256
    # ==================================================

    if primitive == "SHA256":

        return make_result(
            "low",
            10,
            "SHA-256 is currently considered suitable "
            "for general cryptographic hashing.",
            "No immediate algorithm replacement required.",
            None
        )

    # ==================================================
    # SHA-512
    # ==================================================

    if primitive == "SHA512":

        return make_result(
            "low",
            10,
            "SHA-512 is currently considered suitable "
            "for general cryptographic hashing.",
            "No immediate algorithm replacement required.",
            None
        )

    # ==================================================
    # SHA-3
    # ==================================================

    if primitive == "SHA3":

        return make_result(
            "low",
            10,
            "SHA-3 is a modern cryptographic hash family.",
            "No immediate algorithm replacement required.",
            None
        )

    # ==================================================
    # ECDSA
    # ==================================================

    if primitive == "ECDSA":

        return make_result(
            "medium",
            55,
            "ECDSA provides classical security but is "
            "not resistant to large-scale quantum attacks.",
            "Plan migration to a post-quantum signature scheme.",
            "ML-DSA or another approved PQ signature scheme"
        )

    # ==================================================
    # Unknown
    # ==================================================

    if broken:

        return make_result(
            "critical",
            100,
            "The scanner marked this cryptographic primitive "
            "as classically broken.",
            "Replace the primitive with an approved modern "
            "cryptographic algorithm.",
            "Context dependent"
        )

    return make_result(
        "medium",
        50,
        "Cryptographic primitive was detected but the "
        "security properties could not be fully determined "
        "from the available static-analysis context.",
        "Review the implementation and configuration.",
        "Context dependent"
    )


# --------------------------------------------------
# Analyze complete CBOM
# --------------------------------------------------

def analyze_cbom(cbom):

    components = cbom.get(
        "components",
        []
    )

    analyzed_components = []

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    total_score = 0

    for component in components:

        risk = analyze_component(
            component
        )

        analyzed = {
            **component,
            "risk": risk,
        }

        analyzed_components.append(
            analyzed
        )

        severity = risk["severity"]

        if severity in severity_counts:
            severity_counts[severity] += 1

        total_score += risk["score"]

    # ----------------------------------------------
    # Overall risk
    # ----------------------------------------------

    if not components:

        overall_severity = "info"
        overall_score = 0

    else:

        overall_score = round(
            total_score / len(components)
        )

        if severity_counts["critical"] > 0:
            overall_severity = "critical"

        elif severity_counts["high"] > 0:
            overall_severity = "high"

        elif severity_counts["medium"] > 0:
            overall_severity = "medium"

        else:
            overall_severity = "low"

    return {
        "overallRisk": {
            "severity": overall_severity,
            "score": overall_score,
        },

        "severityCounts": severity_counts,

        "components": analyzed_components,
    }