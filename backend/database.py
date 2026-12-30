
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_bcrypt import Bcrypt

# Database connection
db = SQLAlchemy()

# Login and session management
login_manager = LoginManager()

# Password hashing
bcrypt = Bcrypt()
