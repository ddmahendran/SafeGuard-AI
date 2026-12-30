from flask import Blueprint, jsonify
from flask_login import login_required

from backend.services.evaluation_service import get_evaluation

evaluation_bp = Blueprint("evaluation", __name__)


@evaluation_bp.route("/api/model-evaluation", methods=["GET"])
@login_required
def model_evaluation():
    """Return saved/baseline evaluation results for the scam and cyberbullying
    models. Computed from the saved models on a reproduced held-out split; never
    fabricated. Returns 200 with an explicit unavailable state if data/models
    are missing, so the frontend can show a clear message."""
    result = get_evaluation()
    if result.get("available"):
        return jsonify(result), 200
    return jsonify({
        "available": False,
        "reason": result.get("reason", "Evaluation results are unavailable."),
        "models": [],
        "errors": result.get("errors", []),
    }), 200
