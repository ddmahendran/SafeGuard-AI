from pathlib import Path
from flask import Flask, jsonify, request, redirect, send_from_directory
from backend.config import Config
from backend.database import db, login_manager, bcrypt

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "Frontend"

def create_app():
    app = Flask(__name__, static_folder=str(FRONTEND_DIR / "assets"), static_url_path="/assets")
    app.config.from_object(Config)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    login_manager.init_app(app)
    bcrypt.init_app(app)
    login_manager.login_view = None

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required"}), 401
        return redirect("/")

    from backend.models.user import User
    from backend.models.scan import Scan

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    from backend.routes.auth import auth_bp
    from backend.routes.scan import scan_bp
    from backend.routes.profile import profile_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(profile_bp)
    from backend.routes.uploads import uploads_bp
    from backend.routes.urlqr import urlqr_bp
    from backend.routes.evaluation import evaluation_bp
    app.register_blueprint(uploads_bp)
    app.register_blueprint(urlqr_bp)
    app.register_blueprint(evaluation_bp)

    pages = ["index.html","register.html","dashboard.html","scanner.html","uploads.html","url-qr.html","history.html","profile.html","settings.html","model-performance.html"]
    @app.route("/")
    def index():
        return send_from_directory(FRONTEND_DIR, "index.html")
    for p in pages:
        def make(p):
            def page():
                return send_from_directory(FRONTEND_DIR, p)
            page.__name__ = "page_" + p.replace(".", "_")
            return page
        app.add_url_rule("/" + p, endpoint="page_" + p.replace(".", "_"), view_func=make(p))

    @app.errorhandler(413)
    def request_entity_too_large(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "File too large. Maximum upload size is 10 MB."}), 413
        return redirect("/")

    with app.app_context():
        db.create_all()
    return app

app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
