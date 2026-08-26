"""
detector.py — Hour 6-8 module

Matches CallSite objects (from extractor.py) against the crypto
signature DB, and produces Finding objects with as much real context
as the AST actually gave us (key size, mode, purpose). Never guesses
what it can't determine.
"""
import re
import yaml

from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Optional

from scanner.extractor import CallSite, extract_file


BASE_DIR = Path(__file__).resolve().parent.parent

SIGNATURES_PATH = (
    BASE_DIR /
    "signatures" /
    "crypto_signatures.yaml"
)

# Parses strings like "aes-256-cbc", "aes-128-gcm", "des-ede3-cbc"
_ARG_DERIVED_RE = re.compile(
    r"(?P<primitive>aes|des|rsa|rc4|chacha20)"
    r"(?:-?(?P<keysize>\d{2,4}))?"
    r"(?:-(?P<mode>cbc|gcm|ecb|ctr|cfb|ofb))?",
    re.IGNORECASE,
)

_HASH_ALIASES = {
    "sha1": ("SHA1", True),
    "sha256": ("SHA256", False),
    "sha512": ("SHA512", False),
    "sha3-256": ("SHA3", False),
    "md5": ("MD5", True),
}

_SIGN_ALIASES = {
    "rsa-sha1": "RSA",
    "rsa-sha256": "RSA",
    "ecdsa-with-sha256": "ECDSA",
}


@dataclass
class Finding:
    file: str
    line: int
    language: str
    primitive: str
    type: str
    purpose: str
    key_size: Optional[int] = None
    mode: Optional[str] = None
    classically_broken: bool = False
    raw_call: str = ""

    def to_dict(self):
        return asdict(self)


def load_signatures():

    with open(
        SIGNATURES_PATH,
        "r",
        encoding="utf-8"
    ) as f:

        return yaml.safe_load(f)


def _match_signature(call: CallSite, signatures, language: str):
    """Return the signature dict whose 'match' pattern is a suffix of call.call_expr."""
    candidates = [s for s in signatures if s["language"] == language]
    # prefer longest match first so "RSA2.generate" beats a shorter accidental substring
    for sig in sorted(candidates, key=lambda s: -len(s["match"])):
        if call.call_expr.endswith(sig["match"]) or sig["match"] in call.call_expr:
            return sig
    return None


def _resolve_arg_derived(sig: dict, call: CallSite) -> Optional[Finding]:
    """Handle JS-style calls where algorithm is a string literal argument."""
    if not call.string_args:
        return None
    arg = call.string_args[0].lower()

    if sig["type"] == "hash":
        if arg in _HASH_ALIASES:
            primitive, broken = _HASH_ALIASES[arg]
            return Finding(call.file, call.line, "javascript", primitive, "hash",
                            sig["purpose"], classically_broken=broken, raw_call=call.call_expr)
        return None

    if sig["type"] == "signature":
        primitive = _SIGN_ALIASES.get(arg)
        if primitive:
            return Finding(call.file, call.line, "javascript", primitive, "signature",
                            sig["purpose"], raw_call=call.call_expr)
        return None

    # symmetric cipher: parse "aes-256-cbc" style strings
    m = _ARG_DERIVED_RE.search(arg)
    if not m:
        return None
    primitive = m.group("primitive").upper()
    key_size = int(m.group("keysize")) if m.group("keysize") else None
    mode = m.group("mode").upper() if m.group("mode") else None
    broken = primitive == "DES"
    return Finding(call.file, call.line, "javascript", primitive, sig["type"],
                    sig["purpose"], key_size=key_size, mode=mode,
                    classically_broken=broken, raw_call=call.call_expr)


def detect_file(path: str) -> List[Finding]:
    signatures = load_signatures()
    ext = path.rsplit(".", 1)[-1]
    language = {"py": "python", "js": "javascript", "ts": "typescript"}.get(ext)
    if language is None:
        return []

    _, calls = extract_file(path)
    findings: List[Finding] = []

    for call in calls:
        sig = _match_signature(call, signatures, language)
        if sig is None:
            continue

        if sig.get("arg_derived"):
            finding = _resolve_arg_derived(sig, call)
            if finding:
                findings.append(finding)
            continue

        # key_size only means something for key-generation / cipher-init calls,
        # not for e.g. PBKDF2 where the first int arg is an iteration count.
        key_size = None
        if sig["purpose"] in ("key-generation",) and call.int_args:
            key_size = call.int_args[0]

        findings.append(Finding(
            file=call.file,
            line=call.line,
            language=language,
            primitive=sig["primitive"],
            type=sig["type"],
            purpose=sig["purpose"],
            key_size=key_size,
            classically_broken=sig.get("classically_broken", False),
            raw_call=call.call_expr,
        ))

    # Dedup: chained calls like hashlib.md5(x).hexdigest() produce two
    # call-sites at the same line for the same underlying primitive.
    # Keep the one whose raw_call matches the signature most exactly
    # (shortest raw_call = closest to the actual crypto call, not the
    # outer chained wrapper).
    deduped = {}
    for f in findings:
        key = (f.file, f.line, f.primitive, f.purpose)
        if key not in deduped or len(f.raw_call) < len(deduped[key].raw_call):
            deduped[key] = f
    return list(deduped.values())