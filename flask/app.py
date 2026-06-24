from flask import Flask

from pki_service import ensure_layout, update_permissions_for_generated_files
from routes import pki_bp


def create_app() -> Flask:
    ensure_layout()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
    app.secret_key = "pki-development-secret-key"
    app.register_blueprint(pki_bp)
    return app


app = create_app()


if __name__ == "__main__":
    update_permissions_for_generated_files()
    app.run(host="127.0.0.1", port=5000, debug=True)
