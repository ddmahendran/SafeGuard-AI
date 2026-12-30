import os, uuid
from pathlib import Path
from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from backend.database import db
from backend.models.scan import Scan
from backend.services.file_service import extract_text_from_file, safe_filename
from backend.services.ml_service import predict

uploads_bp = Blueprint("uploads", __name__)
UPLOAD_DIR = Path(__file__).resolve().parent.parent / "uploads"
ALLOWED = {".txt",".pdf",".docx",".csv",".xlsx",".eml",".mbox",".png",".jpg",".jpeg"}

@uploads_bp.route("/api/upload", methods=["POST"])
@login_required
def upload():
    files = request.files.getlist("files")
    results = []
    total_msgs = 0
    scam_count = 0
    bully_count = 0
    failures = 0
    for f in files:
        fname = secure_filename(f.filename)
        ext = os.path.splitext(fname)[1].lower()
        if ext not in ALLOWED:
            failures += 1
            results.append({"file": fname, "error": "Unsupported type"})
            continue
        tmp = UPLOAD_DIR / f"{uuid.uuid4()}_{fname}"
        f.save(tmp)
        try:
            text = extract_text_from_file(tmp, ext)
            if text.startswith("OCR_ERROR"):
                failures += 1
                results.append({"file": fname, "error": text})
                continue
            # split into messages by lines (limit)
            messages = [m.strip() for m in text.splitlines() if m.strip()][:50]
            if not messages:
                messages = [text[:1000]] if text.strip() else []
            file_res = []
            for m in messages:
                s = predict("scam", m)
                b = predict("cyberbullying", m)
                total_msgs += 1
                if s == 1: scam_count += 1
                if b == 1: bully_count += 1
                file_res.append({"message": m[:200], "scam": s, "cyberbullying": b})
                sc = Scan(user_id=current_user.id, scan_type="file", input_text=m[:500], result="SCAM" if s==1 else "LEGITIMATE", details=f"scam={s}, cyberbullying={b}")
                db.session.add(sc)
            results.append({"file": fname, "messages": file_res})
        except Exception as e:
            failures += 1
            results.append({"file": fname, "error": str(e)})
        finally:
            try:
                tmp.unlink()
            except Exception:
                pass
    db.session.commit()
    return jsonify({
        "total_files": len(files),
        "total_messages": total_msgs,
        "scam_detections": scam_count,
        "cyberbullying_detections": bully_count,
        "failures": failures,
        "results": results
    })
