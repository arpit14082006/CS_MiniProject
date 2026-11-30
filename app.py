"""Flask web application for PhishGuard.

Provides routes:
- GET  /            : Serves the single-page web UI.
- POST /api/analyze : Analyzes a submitted URL string offline and returns risk score and findings.

Security & Privacy Guarantees:
- Strict input validation (type check, empty check, max length check 2048 chars).
- ZERO outgoing HTTP/network requests to the inspected URL.
- Zero persistence: URLs are never stored in any database or written to disk.
"""

from typing import Tuple, Any, Dict
from flask import Flask, render_template, request, jsonify
from detector.scoring import analyze_url

app = Flask(__name__)

# Maximum permissible URL length (RFC standard safety limit)
MAX_URL_LENGTH = 2048


@app.route("/", methods=["GET"])
def index():
    """Render and serve the PhishGuard user interface."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze() -> Tuple[Any, int]:
    """Analyze a candidate URL string and return explainable risk metrics in JSON format.

    Expected JSON payload:
        {"url": "https://example.com"}

    Returns JSON:
        {
            "url": str,
            "score": int,
            "level": "Low" | "Medium" | "High",
            "findings": [
                {"rule": str, "points": int, "explanation": str}
            ],
            "summary": str
        }
    """
    # 1. Validate Content-Type / JSON parsing
    if not request.is_json:
        return jsonify({
            "error": "Bad Request",
            "message": "Request payload must be formatted as application/json."
        }), 400

    payload: Dict[str, Any] = request.get_json(silent=True) or {}

    # 2. Validate field existence
    if "url" not in payload:
        return jsonify({
            "error": "Bad Request",
            "message": "Missing required field: 'url'."
        }), 400

    raw_url = payload.get("url")

    # 3. Validate data type
    if not isinstance(raw_url, str):
        return jsonify({
            "error": "Bad Request",
            "message": "Field 'url' must be a string."
        }), 400

    cleaned_url = raw_url.strip()

    # 4. Validate non-empty content
    if not cleaned_url:
        return jsonify({
            "error": "Bad Request",
            "message": "URL cannot be empty."
        }), 400

    # 5. Validate length constraint (protection against denial of service / memory inflation)
    if len(cleaned_url) > MAX_URL_LENGTH:
        return jsonify({
            "error": "Bad Request",
            "message": f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        }), 400

    # 6. Execute offline analysis
    result = analyze_url(cleaned_url)

    # 7. Return structured results
    return jsonify(result.to_dict()), 200


if __name__ == "__main__":
    # Run development server locally
    app.run(host="127.0.0.1", port=5000, debug=True)
