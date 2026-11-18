from flask import Flask, jsonify, render_template, request


app = Flask(__name__)


@app.get("/")
def home():
    return render_template("index.html", public_demo=True)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/search")
def search():
    return jsonify(page="search", query=request.args.get("q", ""), status="ok")


@app.post("/browser-marker")
def set_browser_marker():
    response = jsonify(status="marker_set", expires_in=3600)
    response.set_cookie(
        "lab_browser_marker", "1", max_age=3600, httponly=True, samesite="Lax", secure=True
    )
    return response
