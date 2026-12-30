from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from backend.database import db, bcrypt
from backend.models.user import User

profile_bp = Blueprint("profile", __name__)

@profile_bp.route("/api/profile", methods=["GET"])
@login_required
def get_profile():
    return jsonify({"username": current_user.username, "email": current_user.email})

@profile_bp.route("/api/profile", methods=["PUT"])
@login_required
def update_profile():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    if username:
        current_user.username = username
    db.session.commit()
    return jsonify({"message": "updated"})

@profile_bp.route("/api/change-password", methods=["POST"])
@login_required
def change_password():
    data = request.get_json() or {}
    old = data.get("old_password", "")
    new = data.get("new_password", "")
    if not bcrypt.check_password_hash(current_user.password_hash, old):
        return jsonify({"error": "Wrong password"}), 400
    current_user.password_hash = bcrypt.generate_password_hash(new).decode()
    db.session.commit()
    return jsonify({"message": "password changed"})
