from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from datetime import datetime, timezone, timedelta
from backend.database import db
from backend.models.scan import Scan
from backend.services.ml_service import predict

scan_bp = Blueprint("scan", __name__)

@scan_bp.route("/api/scan", methods=["POST"])
@login_required
def scan():
    data = request.get_json() or {}
    text = data.get("text", "")
    scam = predict("scam", text)
    bully = predict("cyberbullying", text)
    result = "SCAM" if scam == 1 else "LEGITIMATE"
    details = f"scam={scam}, cyberbullying={bully}"
    s = Scan(user_id=current_user.id, scan_type="text", input_text=text[:500], result=result, details=details)
    db.session.add(s)
    db.session.commit()
    return jsonify({"scam": scam, "cyberbullying": bully, "result": result})

@scan_bp.route("/api/history", methods=["GET"])
@login_required
def history():
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.created_at.desc()).all()
    return jsonify([{"id": s.id, "type": s.scan_type, "result": s.result, "details": s.details, "input_text": s.input_text, "date": s.created_at.isoformat()} for s in scans])

@scan_bp.route("/api/history/<int:sid>", methods=["DELETE"])
@login_required
def delete_scan(sid):
    s = Scan.query.filter_by(id=sid, user_id=current_user.id).first_or_404()
    db.session.delete(s)
    db.session.commit()
    return jsonify({"message": "deleted"})

def _risk_level(result):
    r = (result or "").lower()
    # Critical is the highest tier; count it as high/flagged for dashboard stats.
    if "critical" in r:
        return "high"
    if "high" in r:
        return "high"
    if "medium" in r:
        return "medium"
    if "low" in r:
        return "low"
    return "other"


def _risk_counts(scans, scan_type):
    counts = {"high": 0, "medium": 0, "low": 0, "other": 0}
    for s in scans:
        if s.scan_type == scan_type:
            counts[_risk_level(s.result)] += 1
    return counts


@scan_bp.route("/api/dashboard", methods=["GET"])
@login_required
def dashboard():
    scans = Scan.query.filter_by(user_id=current_user.id).all()

    # Message-based classifications (text + file only). URL/QR risk is kept separate.
    message_scans = [s for s in scans if s.scan_type in ("text", "file")]
    url_scans = [s for s in scans if s.scan_type == "url"]
    qr_scans = [s for s in scans if s.scan_type == "qr"]

    safe = sum(1 for s in message_scans
               if s.result == "LEGITIMATE"
               and "scam=1" not in (s.details or "")
               and "cyberbullying=1" not in (s.details or ""))
    scam = sum(1 for s in message_scans if s.result == "SCAM")
    bullying = sum(1 for s in message_scans if "cyberbullying=1" in (s.details or ""))

    url_counts = _risk_counts(scans, "url")
    qr_counts = _risk_counts(scans, "qr")

    # Last 7 calendar days (UTC), oldest -> newest, including zero-scan days.
    today = datetime.now(timezone.utc).date()
    buckets = {today - timedelta(days=i): {"total": 0, "flagged": 0} for i in range(6, -1, -1)}
    for s in scans:
        d = s.created_at.date()
        if d in buckets:
            buckets[d]["total"] += 1
            flagged = (s.scan_type in ("text", "file") and s.result == "SCAM") or (
                s.scan_type in ("url", "qr") and _risk_level(s.result) == "high"
            )
            if flagged:
                buckets[d]["flagged"] += 1

    last7 = [
        {"date": d.isoformat(), "total": v["total"], "flagged": v["flagged"]}
        for d, v in sorted(buckets.items())
    ]

    return jsonify({
        "total": len(scans),
        "safe": safe,
        "scam": scam,
        "bullying": bullying,
        "url": len(url_scans),
        "qr": len(qr_scans),
        "url_high": url_counts["high"],
        "url_medium": url_counts["medium"],
        "url_low": url_counts["low"],
        "url_other": url_counts["other"],
        "qr_high": qr_counts["high"],
        "qr_medium": qr_counts["medium"],
        "qr_low": qr_counts["low"],
        "qr_other": qr_counts["other"],
        "last7": last7,
    })
