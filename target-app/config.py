import os
import secrets

import connexion
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException


def _secret_key():
    """Return the JWT/session signing key from the environment.

    Secrets must never be committed to the repository. Operators provide the
    key through ``SECRET_KEY``/``JWT_SECRET_KEY`` (for example a masked CI/CD
    variable or a container secret). If neither is set we generate a strong
    ephemeral key so the application still starts, but tokens will not survive
    a process restart in that case.
    """
    return os.getenv("JWT_SECRET_KEY") or os.getenv("SECRET_KEY") or secrets.token_hex(32)


vuln_app = connexion.App(__name__, specification_dir="./openapi_specs")

SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(
    vuln_app.app.root_path, "database/database.db"
)
vuln_app.app.config["SQLALCHEMY_DATABASE_URI"] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

vuln_app.app.config["SECRET_KEY"] = _secret_key()
# start the db
db = SQLAlchemy(vuln_app.app)


def custom_problem_handler(error):
    # Custom error handler for clarity in structure
    response = jsonify(
        {
            "status": "fail",
            "message": getattr(error, "detail", "An error occurred"),
        }
    )
    response.status_code = error.status
    return response


vuln_app.add_error_handler(ProblemException, custom_problem_handler)

vuln_app.add_api("openapi3.yml")
