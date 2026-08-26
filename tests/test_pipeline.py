"""
tests/test_pipeline.py
Position: tests/ folder, alongside the existing tests/test_scanner.py

Integration test: exercises the real HTTP surface of scanner/api.py
end-to-end, the same way the dashboard does it.

register -> login -> upload -> trigger scan -> poll status -> findings
-> cbom -> (anchor -> verify, auto-skipped if no local Hardhat node is
reachable, since that step needs a live chain).

Run with:
    python3 -m pytest tests/test_pipeline.py -v

To include the on-chain steps, start a local Hardhat node first:
    cd blockchain && npx hardhat node
"""

import io
import json
import pathlib
import socket
import time
import uuid
import zipfile

import pytest


def _hardhat_is_up():
    try:
        with socket.create_connection(("127.0.0.1", 8545), timeout=1):
            return True
    except OSError:
        return False


@pytest.fixture()
def client():
    from scanner.api import app
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


@pytest.fixture()
def sample_zip_bytes():
    """Zips up tests/sample_repo in-memory so /repos/upload gets a real ZIP."""
    sample_dir = pathlib.Path(__file__).parent / "sample_repo"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path in sample_dir.rglob("*"):
            if path.is_file():
                zf.write(path, arcname=path.relative_to(sample_dir.parent))
    buf.seek(0)
    return buf


def _register_and_login(client, username=None, password="pw12345678"):
    username = username or f"tester_{uuid.uuid4().hex[:8]}"

    client.post("/auth/register", json={
        "username": username,
        "password": password,
    })

    resp = client.post("/auth/login", json={
        "username": username,
        "password": password,
    })

    assert resp.status_code == 200
    return resp.get_json()["token"]


# --------------------------------------------------
# Auth
# --------------------------------------------------

def test_register_and_login(client):
    username = f"tester_{uuid.uuid4().hex[:8]}"

    resp = client.post("/auth/register", json={
        "username": username,
        "password": "correct horse battery staple",
        "role": "developer",
    })
    assert resp.status_code == 201

    resp = client.post("/auth/login", json={
        "username": username,
        "password": "correct horse battery staple",
    })
    assert resp.status_code == 200

    body = resp.get_json()
    assert "token" in body
    assert body["user"]["username"] == username


def test_login_rejects_wrong_password(client):
    username = f"tester_{uuid.uuid4().hex[:8]}"

    client.post("/auth/register", json={
        "username": username,
        "password": "correct-password",
    })

    resp = client.post("/auth/login", json={
        "username": username,
        "password": "wrong-password",
    })
    assert resp.status_code == 401


def test_upload_requires_auth(client, sample_zip_bytes):
    resp = client.post(
        "/repos/upload",
        data={"file": (sample_zip_bytes, "sample_repo.zip")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 401


# --------------------------------------------------
# Full pipeline
# --------------------------------------------------

def test_full_scan_pipeline(client, sample_zip_bytes):
    token = _register_and_login(client)
    auth_header = {"Authorization": f"Bearer {token}"}

    # 1. upload
    upload_resp = client.post(
        "/repos/upload",
        data={"file": (sample_zip_bytes, "sample_repo.zip")},
        content_type="multipart/form-data",
        headers=auth_header,
    )
    assert upload_resp.status_code == 201
    repo_id = upload_resp.get_json()["repoId"]

    # 2. trigger scan
    scan_resp = client.post(f"/scan/{repo_id}")
    assert scan_resp.status_code == 202
    scan_id = scan_resp.get_json()["scanId"]

    # 3. poll status until the background job finishes
    for _ in range(30):
        status_resp = client.get(f"/scan/{scan_id}/status")
        status = status_resp.get_json()["status"]
        if status == "complete":
            break
        time.sleep(0.5)
    else:
        pytest.fail("scan did not complete in time")

    # 4. findings
    findings_resp = client.get(f"/scan/{scan_id}/findings")
    assert findings_resp.status_code == 200
    findings = findings_resp.get_json()
    assert len(findings) > 0, (
        "sample_repo has real crypto usage; findings should not be empty"
    )

    # 5. cbom
    cbom_resp = client.get(f"/scan/{scan_id}/cbom")
    assert cbom_resp.status_code == 200
    cbom = cbom_resp.get_json()
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["summary"]["totalCryptographicComponents"] > 0

    # 6. anchor + verify - only if a local chain is actually running
    if not _hardhat_is_up():
        pytest.skip(
            "no Hardhat node on 127.0.0.1:8545 - "
            "run `npx hardhat node` in blockchain/ to include this step"
        )

    anchor_resp = client.post(f"/scan/{scan_id}/anchor", headers=auth_header)
    assert anchor_resp.status_code == 200
    anchor_body = anchor_resp.get_json()
    assert anchor_body["txHash"].startswith("0x")
    assert "signature" in anchor_body
    assert anchor_body["signatureAlgorithm"] == "Ed25519"

    verify_resp = client.get(f"/scan/{scan_id}/verify")
    assert verify_resp.status_code == 200
    verify_body = verify_resp.get_json()
    assert verify_body["blockchainVerified"] is True
    assert verify_body["signatureValid"] is True
    assert verify_body["verified"] is True


def test_tamper_detection(client, sample_zip_bytes):
    """Modifying stored findings after anchoring must fail verification."""
    if not _hardhat_is_up():
        pytest.skip(
            "no Hardhat node on 127.0.0.1:8545 - "
            "run `npx hardhat node` in blockchain/ to include this step"
        )

    token = _register_and_login(client)
    auth_header = {"Authorization": f"Bearer {token}"}

    upload_resp = client.post(
        "/repos/upload",
        data={"file": (sample_zip_bytes, "sample_repo.zip")},
        content_type="multipart/form-data",
        headers=auth_header,
    )
    repo_id = upload_resp.get_json()["repoId"]
    scan_id = client.post(f"/scan/{repo_id}").get_json()["scanId"]

    for _ in range(30):
        if client.get(f"/scan/{scan_id}/status").get_json()["status"] == "complete":
            break
        time.sleep(0.5)

    client.post(f"/scan/{scan_id}/anchor", headers=auth_header)

    # Tamper with the stored findings directly via the DB, bypassing the API.
    from database import SessionLocal, Scan

    db = SessionLocal()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    tampered = json.loads(scan.findings_json)
    if tampered:
        tampered[0]["primitive"] = "TAMPERED"
    scan.findings_json = json.dumps(tampered)
    db.commit()
    db.close()

    verify_resp = client.get(f"/scan/{scan_id}/verify")
    verify_body = verify_resp.get_json()

    assert verify_body["blockchainVerified"] is False
    assert verify_body["verified"] is False
