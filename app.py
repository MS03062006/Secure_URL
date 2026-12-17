"""Flask application: web pages and JSON APIs for the Phishing URL Detector.

Run with:  python app.py
"""
import logging
import os

from flask import Flask, jsonify, render_template, request

from config import Config
from ml.feature_extraction import FEATURE_NAMES
from ml.predictor import ModelNotAvailableError, PhishingPredictor, load_metrics
from services.scan_store import InMemoryScanStore
from services.url_validator import validate_url

DISCLAIMER = ("This is a statistical estimate based only on the text of the URL. "
              "No URL can be guaranteed safe. Stay careful with links, attachments and login pages.")

CSP = ("default-src 'self'; "
       "script-src 'self' https://cdn.jsdelivr.net; "
       "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; "
       "img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

logger = logging.getLogger(__name__)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    # Temporary storage. To use a database later, replace this one line.
    app.extensions["scan_store"] = InMemoryScanStore(max_items=app.config["MAX_STORED_SCANS"])

    try:
        app.extensions["predictor"] = PhishingPredictor.load(
            app.config["MODEL_PATH"],
            threshold=app.config["PHISHING_THRESHOLD"],
            risk_low_max=app.config["RISK_LOW_MAX"],
            risk_medium_max=app.config["RISK_MEDIUM_MAX"],
            use_brand_rule=app.config["USE_BRAND_RULE"],
        )
        app.config["MODEL_ERROR"] = None
    except ModelNotAvailableError as exc:
        app.extensions["predictor"] = None
        app.config["MODEL_ERROR"] = str(exc)

    register_routes(app)
    register_error_handlers(app)

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    return app


def _summary(metrics):
    """Numbers for the home page, taken only from the saved evaluation report."""
    if not metrics:
        return None
    dataset = metrics.get("dataset", {})
    scores = metrics.get("metrics", {})
    return {
        "rows": dataset.get("rows_used"),
        "features": len(FEATURE_NAMES),
        "accuracy": scores.get("accuracy"),
        "f1_score": scores.get("f1_score"),
    }


def register_routes(app):
    @app.get("/")
    def index():
        return render_template("index.html", active="home",
                               model_ready=app.extensions["predictor"] is not None,
                               model_error=app.config["MODEL_ERROR"],
                               summary=_summary(load_metrics(app.config["METRICS_PATH"])),
                               feature_count=len(FEATURE_NAMES))

    @app.get("/dashboard")
    def dashboard():
        return render_template("dashboard.html", active="dashboard")

    @app.get("/about")
    def about():
        return render_template("about.html", active="about", feature_names=FEATURE_NAMES)

    @app.post("/api/analyze")
    def analyze():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "url" not in payload:
            return jsonify(error='Send a JSON body like {"url": "https://example.com"}.'), 400

        result = validate_url(payload["url"], app.config["MAX_URL_LENGTH"])
        if not result.is_valid:
            return jsonify(error=result.error), 400

        predictor = app.extensions["predictor"]
        if predictor is None:
            return jsonify(error=app.config["MODEL_ERROR"]), 503

        try:
            prediction = predictor.predict(result.normalized_url)
        except ValueError:
            return jsonify(error="This URL could not be analyzed."), 400
        except Exception:  # never leak internals to the browser
            logger.exception("Prediction failed")
            return jsonify(error="Something went wrong while analyzing the URL. Please try again."), 500

        record = app.extensions["scan_store"].add_scan(
            result.normalized_url, prediction["classification"],
            prediction["risk_level"], prediction["phishing_probability"])

        return jsonify({
            "scan_id": record.scan_id,
            "url": result.normalized_url,
            "notes": result.notes,
            "classification": prediction["classification"],
            "phishing_probability": prediction["phishing_probability"],
            "risk_level": prediction["risk_level"],
            "decision_note": prediction["decision_note"],
            "scanned_at": record.scanned_at,
            "indicators": prediction["indicators"],
            "features": prediction["features"],
            "disclaimer": DISCLAIMER,
        })

    @app.get("/api/dashboard-data")
    def dashboard_data():
        store = app.extensions["scan_store"]
        return jsonify(stats=store.get_stats(),
                       recent=[r.to_dict() for r in store.get_recent(10)])

    @app.get("/api/model-info")
    def model_info():
        metrics = load_metrics(app.config["METRICS_PATH"])
        return jsonify(model_ready=app.extensions["predictor"] is not None,
                       error=app.config["MODEL_ERROR"], report=metrics)


def register_error_handlers(app):
    def respond(error, status, title, message):
        if request.path.startswith("/api/"):
            return jsonify(error=message), status
        return render_template("error.html", status=status, title=title, message=message), status

    @app.errorhandler(404)
    def not_found(error):
        return respond(error, 404, "Page not found", "That page does not exist.")

    @app.errorhandler(405)
    def not_allowed(error):
        return respond(error, 405, "Method not allowed", "That action is not supported here.")

    @app.errorhandler(413)
    def too_large(error):
        return respond(error, 413, "Request too large", "The request was too large.")

    @app.errorhandler(500)
    def server_error(error):
        return respond(error, 500, "Server error", "Something went wrong on our side. Please try again.")


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
