"""
Hour 14-16: spot-check that findings match what a human reading the
sample repo would actually flag. This is the "manually verify 10+
detections" step from the roadmap, turned into a real regression test.
"""
import pytest
from scanner.detector import detect_file
from scanner.pipeline import scan_repo

SAMPLE_REPO = "tests/sample_repo"


def _findings_for(path):
    return {(f.primitive, f.purpose, f.line) for f in detect_file(path)}


def test_auth_py_detects_weak_md5():
    findings = _findings_for(f"{SAMPLE_REPO}/auth.py")
    assert ("MD5", "hash", 10) in findings


def test_auth_py_detects_ok_sha256():
    findings = _findings_for(f"{SAMPLE_REPO}/auth.py")
    assert ("SHA256", "hash", 14) in findings


def test_auth_py_detects_rsa_2048_keygen():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/auth.py")
                if f.primitive == "RSA" and f.purpose == "key-generation" and f.line == 18]
    assert len(findings) == 1
    assert findings[0].key_size == 2048


def test_auth_py_detects_weak_rsa_1024():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/auth.py")
                if f.primitive == "RSA" and f.line == 34]
    assert len(findings) == 1
    assert findings[0].key_size == 1024


def test_auth_py_detects_rsa_signature_purpose():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/auth.py") if f.line == 23]
    assert len(findings) == 1
    assert findings[0].primitive == "RSA"
    assert findings[0].purpose == "signature"


def test_js_detects_aes_256_cbc_from_string_arg():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/crypto_utils.js") if f.line == 5]
    assert len(findings) == 1
    assert findings[0].primitive == "AES"
    assert findings[0].key_size == 256
    assert findings[0].mode == "CBC"


def test_js_detects_weak_sha1():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/crypto_utils.js") if f.line == 18]
    assert len(findings) == 1
    assert findings[0].primitive == "SHA1"
    assert findings[0].classically_broken is True


def test_js_detects_rsa_signature():
    findings = [f for f in detect_file(f"{SAMPLE_REPO}/crypto_utils.js") if f.line == 12]
    assert len(findings) == 1
    assert findings[0].primitive == "RSA"
    assert findings[0].purpose == "signature"


def test_full_repo_scan_shape_matches_contract():
    result = scan_repo(SAMPLE_REPO)
    assert result["status"] == "complete"
    assert "scanId" in result
    assert result["filesScanned"] == 2
    assert len(result["findings"]) == 10
    for f in result["findings"]:
        assert set(f.keys()) >= {"file", "line", "language", "primitive", "type", "purpose", "id"}


def test_unsupported_file_is_skipped_not_faked(tmp_path):
    (tmp_path / "notes.txt").write_text("this is not code")
    (tmp_path / "auth.py").write_text(open(f"{SAMPLE_REPO}/auth.py").read())
    result = scan_repo(str(tmp_path))
    assert any(s["file"] == "notes.txt" for s in result["filesSkipped"])
    assert result["filesScanned"] == 1
