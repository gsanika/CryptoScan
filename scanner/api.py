import json
import threading
import uuid
import traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import shutil
import zipfile
from werkzeug.utils import secure_filename
from flask import Flask, jsonify, render_template, request
from scanner.pipeline import scan_repo

from database import (
    init_db,
    SessionLocal,
    Repository,
    Scan,
    User,
)

from cbom import generate_cbom
from blockchain_client import anchor_scan, verify_scan
from signing import sign_hash, verify_signature, get_public_key_pem
from auth import (
    hash_password,
    verify_password,
    issue_token,
    login_required,
    VALID_ROLES,
    JWT_EXPIRY_HOURS,
)

# --------------------------------------------------
# Flask setup
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
UPLOAD_DIR = BASE_DIR / "uploads"

UPLOAD_DIR.mkdir(
    parents=True,
    exist_ok=True
)

TEMPLATE_DIR = BASE_DIR / "templates"

app = Flask(
    __name__,
    template_folder=str(TEMPLATE_DIR)
)

executor = ThreadPoolExecutor(max_workers=4)

LOCK = threading.Lock()


# --------------------------------------------------
# Initialize database
# --------------------------------------------------

init_db()


# --------------------------------------------------
# Home page
# --------------------------------------------------

@app.route("/")
def home():

    return render_template("index.html")


# --------------------------------------------------
# Auth: register
# --------------------------------------------------

@app.route(
    "/auth/register",
    methods=["POST"]
)
def register():

    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "developer").strip().lower()

    if not username or not password:
        return jsonify({
            "error": "username and password are required"
        }), 400

    if len(password) < 8:
        return jsonify({
            "error": "password must be at least 8 characters"
        }), 400

    if role not in VALID_ROLES:
        return jsonify({
            "error": f"role must be one of {list(VALID_ROLES)}"
        }), 400

    db = SessionLocal()

    try:

        existing = (
            db.query(User)
            .filter(User.username == username)
            .first()
        )

        if existing:
            return jsonify({
                "error": "username already taken"
            }), 409

        user = User(
            username=username,
            password_hash=hash_password(password),
            role=role,
        )

        db.add(user)
        db.commit()
        db.refresh(user)

        return jsonify({
            "id": user.id,
            "username": user.username,
            "role": user.role,
        }), 201

    except Exception as e:

        db.rollback()

        return jsonify({
            "error": str(e)
        }), 500

    finally:

        db.close()


# --------------------------------------------------
# Auth: login
# --------------------------------------------------

@app.route(
    "/auth/login",
    methods=["POST"]
)
def login():

    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({
            "error": "username and password are required"
        }), 400

    db = SessionLocal()

    try:

        user = (
            db.query(User)
            .filter(User.username == username)
            .first()
        )

        if not user or not verify_password(password, user.password_hash):
            return jsonify({
                "error": "invalid username or password"
            }), 401

        token = issue_token(user)

        return jsonify({
            "token": token,
            "tokenType": "Bearer",
            "expiresInHours": JWT_EXPIRY_HOURS,
            "user": {
                "id": user.id,
                "username": user.username,
                "role": user.role,
            },
        })

    finally:

        db.close()


# --------------------------------------------------
# Repository upload
# --------------------------------------------------

UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)


@app.route(
    "/repos/upload",
    methods=["POST"]
)
@login_required
def upload_repo():

    if "file" not in request.files:
        return jsonify({
            "error": "No file uploaded"
        }), 400

    file = request.files["file"]

    if not file or file.filename == "":
        return jsonify({
            "error": "No file selected"
        }), 400

    filename = secure_filename(file.filename)

    if not filename.lower().endswith(".zip"):
        return jsonify({
            "error": "Only ZIP files are supported"
        }), 400

    # --------------------------------------------------
    # Save ZIP
    # --------------------------------------------------

    zip_path = UPLOAD_DIR / filename

    file.save(str(zip_path))

    # --------------------------------------------------
    # Create unique extraction directory
    # --------------------------------------------------

    repo_id = str(uuid.uuid4())

    extract_dir = UPLOAD_DIR / repo_id
    extract_dir.mkdir(parents=True, exist_ok=True)

    # --------------------------------------------------
    # Extract ZIP safely
    # --------------------------------------------------

    try:

        with zipfile.ZipFile(zip_path, "r") as z:

            for member in z.infolist():

                member_path = extract_dir / member.filename

                # Prevent ZIP path traversal
                if not str(member_path.resolve()).startswith(
                    str(extract_dir.resolve())
                ):
                    return jsonify({
                        "error": "Unsafe ZIP file"
                    }), 400

            z.extractall(extract_dir)

    except zipfile.BadZipFile:

        shutil.rmtree(extract_dir, ignore_errors=True)
        zip_path.unlink(missing_ok=True)

        return jsonify({
            "error": "Invalid ZIP file"
        }), 400

    # --------------------------------------------------
    # Create repository record
    # --------------------------------------------------

    db = SessionLocal()

    try:

        repo = Repository(
            name=Path(filename).stem,
            path=str(extract_dir)
        )

        db.add(repo)
        db.commit()
        db.refresh(repo)

        return jsonify({
            "repoId": repo.id,
            "name": repo.name,
            "path": repo.path,
            "status": "uploaded"
        }), 201

    except Exception as e:

        db.rollback()

        shutil.rmtree(extract_dir, ignore_errors=True)

        return jsonify({
            "error": str(e)
        }), 500

    finally:

        db.close()
        
# --------------------------------------------------
# Background scan worker
# --------------------------------------------------

def _run_scan(scan_id: str, repo_path: str):

    db = SessionLocal()

    try:

        # --------------------------------------------
        # Update status -> running
        # --------------------------------------------

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan:
            scan.status = "running"
            db.commit()

        # --------------------------------------------
        # Run actual scanner
        # --------------------------------------------

        result = scan_repo(
            repo_path,
            scan_id=scan_id
        )

        # --------------------------------------------
        # Get actual findings
        # --------------------------------------------

        findings = result.get(
            "findings",
            []
        )

        # --------------------------------------------
        # Generate CBOM
        # --------------------------------------------

        cbom = generate_cbom(
            findings
        )

        # --------------------------------------------
        # Find scan again
        # --------------------------------------------

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan:

            # ----------------------------------------
            # Save scan status
            # ----------------------------------------

            scan.status = "complete"

            # ----------------------------------------
            # Save findings
            # ----------------------------------------

            scan.findings_json = json.dumps(
                result
            )

            # ----------------------------------------
            # Save CBOM
            # ----------------------------------------

            scan.cbom_json = json.dumps(
                cbom
            )

            db.commit()

    except Exception as e:

        print(f"Scan {scan_id} failed: {e}")
        traceback.print_exc()

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan:

            scan.status = "failed"

            scan.findings_json = json.dumps({
                "scanId": scan_id,
                "status": "failed",
                "error": str(e),
                "findings": []
            })

            db.commit()

    finally:

        db.close()


# --------------------------------------------------
# Start scan
# --------------------------------------------------

@app.route(
    "/scan/<repo_id>",
    methods=["POST"]
)
def trigger_scan(repo_id):

    db = SessionLocal()

    try:

        # --------------------------------------------------
        # Find repository by numeric ID OR name
        # --------------------------------------------------

        repo = None

        # Example:
        # /scan/1
        if repo_id.isdigit():

            repo = (
                db.query(Repository)
                .filter(
                    Repository.id == int(repo_id)
                )
                .first()
            )

        # Example:
        # /scan/demo-repo
        else:

            repo = (
                db.query(Repository)
                .filter(
                    Repository.name == repo_id
                )
                .first()
            )

        # --------------------------------------------------
        # Repository not found
        # --------------------------------------------------

        if repo is None:

            return jsonify({
                "error": f"unknown repoId {repo_id}"
            }), 404

        # --------------------------------------------------
        # Create scan ID
        # --------------------------------------------------

        scan_id = str(uuid.uuid4())

        scan = Scan(
            id=scan_id,
            repo_id=repo.id,
            status="queued",
            findings_json=None,
        )

        db.add(scan)
        db.commit()

        # --------------------------------------------------
        # Start background scan
        # --------------------------------------------------

        executor.submit(
            _run_scan,
            scan_id,
            repo.path
        )

        # --------------------------------------------------
        # Return immediately
        # --------------------------------------------------

        return jsonify({
            "scanId": scan_id,
            "status": "queued"
        }), 202

    except Exception as e:

        db.rollback()

        return jsonify({
            "error": str(e)
        }), 500

    finally:

        db.close()

# --------------------------------------------------
# Get findings
# --------------------------------------------------

@app.route(
    "/scan/<scan_id>/findings",
    methods=["GET"]
)
def get_findings(scan_id):

    db = SessionLocal()

    try:

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:

            return jsonify({
                "error": "unknown scanId"
            }), 404

        # --------------------------------------------
        # Scan still running
        # --------------------------------------------

        if not scan.findings_json:

            return jsonify({
                "scanId": scan_id,
                "status": scan.status,
                "findings": []
            })

        # --------------------------------------------
        # Return stored result
        # --------------------------------------------

        try:

            result = json.loads(
                scan.findings_json
            )

        except json.JSONDecodeError:

            result = {
                "scanId": scan_id,
                "status": scan.status,
                "findings": []
            }

        return jsonify(result)

    finally:

        db.close()


# --------------------------------------------------
# Get scan status
# --------------------------------------------------

@app.route(
    "/scan/<scan_id>/status",
    methods=["GET"]
)
def get_status(scan_id):

    db = SessionLocal()

    try:

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:

            return jsonify({
                "error": "unknown scanId"
            }), 404

        return jsonify({
            "scanId": scan_id,
            "status": scan.status
        })

    finally:

        db.close()

# --------------------------------------------------
# Get CBOM
# --------------------------------------------------

@app.route(
    "/scan/<scan_id>/cbom",
    methods=["GET"]
)
def get_cbom(scan_id):

    db = SessionLocal()

    try:

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:

            return jsonify({
                "error": "unknown scanId"
            }), 404

        # --------------------------------------------
        # Scan hasn't completed
        # --------------------------------------------

        if scan.status != "complete":

            return jsonify({
                "scanId": scan_id,
                "status": scan.status,
                "message": (
                    "CBOM is not available "
                    "until the scan completes."
                )
            }), 202

        # --------------------------------------------
        # CBOM doesn't exist
        # --------------------------------------------

        if not scan.cbom_json:

            return jsonify({
                "scanId": scan_id,
                "error": "CBOM not generated"
            }), 500

        # --------------------------------------------
        # Return CBOM
        # --------------------------------------------

        cbom = json.loads(
            scan.cbom_json
        )

        return jsonify({
            "scanId": scan_id,
            "status": "complete",
            "cbom": cbom
        })

    finally:

        db.close()

# --------------------------------------------------
# Anchor scan on blockchain
# --------------------------------------------------

@app.route(
    "/scan/<scan_id>/anchor",
    methods=["POST"]
)
@login_required
def anchor(scan_id):

    db = SessionLocal()

    try:

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:
            return jsonify({
                "error": "unknown scanId"
            }), 404

        if scan.status != "complete":
            return jsonify({
                "error": "scan is not complete"
            }), 400

        if not scan.findings_json:
            return jsonify({
                "error": "scan results unavailable"
            }), 400

        # --------------------------------------------
        # Compute deterministic hash of scan results
        # --------------------------------------------

        scan_data = json.loads(scan.findings_json)

        canonical_json = json.dumps(
            scan_data,
            sort_keys=True,
            separators=(",", ":")
        )

        import hashlib

        scan_hash = hashlib.sha256(
            canonical_json.encode("utf-8")
        ).hexdigest()

        # --------------------------------------------
        # REAL digital signature (private key -> signature)
        # --------------------------------------------

        signature_hex = sign_hash(scan_hash)
        signer_public_key = get_public_key_pem()

        # --------------------------------------------
        # REAL blockchain transaction
        # --------------------------------------------

        result = anchor_scan(
            scan_id,
            scan_hash
        )

        # --------------------------------------------
        # Persist signature alongside the anchor record
        # --------------------------------------------

        scan.signature_hex = signature_hex
        scan.signer_public_key = signer_public_key

        db.commit()

        return jsonify({
            "scanId": scan_id,
            "scanHash": scan_hash,
            "signature": signature_hex,
            "signatureAlgorithm": "Ed25519",
            "txHash": result["txHash"],
            "blockNumber": result["blockNumber"],
            "contractAddress": result["contractAddress"],
            "status": result["status"]
        })

    except Exception as e:

        traceback.print_exc()

        return jsonify({
            "error": str(e)
        }), 500

    finally:

        db.close()      

 # --------------------------------------------------
# Verify scan against blockchain
# --------------------------------------------------

@app.route(
    "/scan/<scan_id>/verify",
    methods=["GET"]
)
def verify(scan_id):

    db = SessionLocal()

    try:

        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:
            return jsonify({
                "error": "unknown scanId"
            }), 404

        if not scan.findings_json:
            return jsonify({
                "error": "scan results unavailable"
            }), 400

        # --------------------------------------------
        # Recompute EXACT same hash
        # --------------------------------------------

        scan_data = json.loads(
            scan.findings_json
        )

        canonical_json = json.dumps(
            scan_data,
            sort_keys=True,
            separators=(",", ":")
        )

        import hashlib

        scan_hash = hashlib.sha256(
            canonical_json.encode("utf-8")
        ).hexdigest()

        # --------------------------------------------
        # REAL blockchain verification
        # --------------------------------------------

        blockchain_verified = verify_scan(
            scan_id,
            scan_hash
        )

        # --------------------------------------------
        # REAL digital signature verification
        # --------------------------------------------

        signature_valid = None

        if scan.signature_hex:
            signature_valid = verify_signature(
                scan_hash,
                scan.signature_hex,
                scan.signer_public_key,
            )

        overall_verified = (
            bool(blockchain_verified)
            and signature_valid is not False
        )

        return jsonify({
            "scanId": scan_id,
            "scanHash": scan_hash,
            "blockchainVerified": bool(blockchain_verified),
            "signatureValid": signature_valid,
            "verified": overall_verified,
            "blockchain": "hardhat-local"
        })

    except Exception as e:

        traceback.print_exc()

        return jsonify({
            "error": str(e)
        }), 500

    finally:

        db.close()         
# --------------------------------------------------
# Run server
# --------------------------------------------------

if __name__ == "__main__":

    print("Cryptoscan API")

    print("\nOpen:")
    print("http://127.0.0.1:5001")

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )