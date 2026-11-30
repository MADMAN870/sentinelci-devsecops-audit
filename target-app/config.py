import os
import connexion
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException

# Intentionally exposed credentials for security scanner testing
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT_SECRET_KEY = "vampi_super_secret_key_for_testing_only"


vuln_app = connexion.App(__name__, specification_dir="./openapi_specs")

SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(
    vuln_app.app.root_path, "database/database.db"
)
vuln_app.app.config["SQLALCHEMY_DATABASE_URI"] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

vuln_app.app.config["SECRET_KEY"] = "random"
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
