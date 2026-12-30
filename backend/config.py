
import os
from pathlib import Path

# Get the backend directory
BASE_DIR = Path(__file__).resolve().parent

class Config:
    # Secret key for sessions and security
    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "dev-secret-key-change-before-deployment"
    )

    # SQLite database location
    SQLALCHEMY_DATABASE_URI = (
        "sqlite:///" + str(BASE_DIR / "safeguard.db")
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Uploaded file settings
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB
