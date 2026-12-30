import os, uuid
from pathlib import Path
from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from backend.database import db
from backend.models.scan import Scan
from backend.services.url_service import inspect_url
from backend.services.qr_service import decode_qr

urlqr_bp = Blueprint("urlqr", __name__)
UPLOAD_DIR = Path(__file__).resolve().parent.parent / "uploads"
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB, matches MAX_CONTENT_LENGTH


def _error(message, status=400):
    return jsonify({"error": message}), status


@urlqr_bp.route("/api/url", methods=["POST"])
@login_required
def url():
    data = request.get_json() or {}
    url = data.get("url", "")
    res = inspect_url(url)
    sc = Scan(user_id=current_user.id, scan_type="url", input_text=url[:500], result=res["risk"], details=str(res["indicators"]))
    db.session.add(sc)
    db.session.commit()
    return jsonify(res)


@urlqr_bp.route("/api/qr", methods=["POST"])
@login_required
def qr():
    f = request.files.get("file")
    if f is None or f.filename is None:
        return _error("No file provided")
    fname = secure_filename(f.filename)
    if not fname:
        return _error("Invalid filename")
    ext = os.path.splitext(fname)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return _error("Unsupported file type. Please upload a PNG, JPG, or JPEG image.")
    if f.content_length == 0 or f.content_length is None:
        # Re-read to confirm size when content_length is unavailable
        pos = f.stream.tell()
        f.stream.seek(0, 2)
        size = f.stream.tell()
        f.stream.seek(pos)
        if size == 0:
            return _error("Empty file")
        if size > MAX_UPLOAD_BYTES:
            return _error("File too large. Maximum upload size is 10 MB.")
    else:
        if f.content_length > MAX_UPLOAD_BYTES:
            return _error("File too large. Maximum upload size is 10 MB.")
    tmp = UPLOAD_DIR / f"{uuid.uuid4()}_{fname}"
    f.save(tmp)
    try:
        res = decode_qr(tmp)
        if "error" in res:
            return _error(res["error"])
        if "url_inspection" in res:
            sc = Scan(user_id=current_user.id, scan_type="qr", input_text=res["decoded"][:500], result=res["url_inspection"]["risk"], details=str(res["url_inspection"]["indicators"]))
        else:
            sc = Scan(user_id=current_user.id, scan_type="qr", input_text=res["decoded"][:500], result="Decoded", details="Plain text QR")
        db.session.add(sc)
        db.session.commit()
        return jsonify(res)
    except Exception as e:
        return _error(f"QR processing failed: {e}")
    finally:
        try:
            tmp.unlink()
        except Exception:
            pass
