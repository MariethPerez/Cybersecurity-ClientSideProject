# app.py – Vulnerable Flask Application

import secrets #FIX CSRF 
import html as html_module
import secrets
from urllib.parse import urlparse
from flask import (Flask, request, render_template_string,
                   redirect, url_for, make_response, jsonify)

app = Flask(__name__)

csrf_token = secrets.token_hex(32)

@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    return response

# In-memory storage
comments = []
users = [
    {"id": 1, "name": "Admin", "email": "admin@example.com", "role": "admin"},
    {"id": 2, "name": "Jane", "email": "jane@example.com", "role": "user"},
]
profile = {"name": "Admin", "email": "admin@example.com"}

# -- VULNERABLE CORS: reflects any Origin without validation --
# @app.after_request
# def add_cors_headers(response):
#     origin = request.headers.get("Origin", "")
#     if origin:
#         response.headers["Access-Control-Allow-Origin"] = origin
#         response.headers["Access-Control-Allow-Credentials"] = "true"
#     return response

#FIX vulnerable CORS

ALLOWED_ORIGINS = {"http://127.0.0.1:5001"}

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin", "")
    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

# ===================== HOME PAGE =====================
HOME_HTML = """
<!DOCTYPE html>
<html>
<head><title>GuestBook Pro</title>
<style>
body {font-family:Arial,sans-serif; max-width:800px; margin:40px auto; padding:0 20px;}
nav {background:#003366; padding:10px; margin-bottom:20px;}
nav a {color:white; margin-right:15px; text-decoration:none;}
.comment {border:1px solid #ccc; padding:10px; margin:5px 0; border-radius:4px;}
input, textarea {width:100%; padding:8px; margin:5px 0; box-sizing:border-box;}
button {background:#003366; color:white; padding:10px 20px; border:none; cursor:pointer; border-radius:4px;}
</style></head>
<body>
<nav>
  <a href="/">Guestbook</a>
  <a href="/search">Search</a>
  <a href="/profile">Profile</a>
  <a href="/api/users">API</a>
</nav>
<h1>Guestbook</h1>
<form method="POST" action="/comment">
  <input name="author" placeholder="Your name" required>
  <textarea name="message" placeholder="Your message" required></textarea>
  <button type="submit">Post Comment</button>
</form>
<h2>Comments</h2>
{% for c in comments %}
<div class="comment">
  <strong>{{ c.author }}</strong>
  <p>{{ c.message }}</p>
</div>
{% endfor %}
</body></html>"""

# =================== SEARCH PAGE ====================
SEARCH_HTML = """
<!DOCTYPE html>
<html>
<head><title>Search - GuestBook Pro</title>
<style>
body {font-family:Arial,sans-serif; max-width:800px; margin:40px auto; padding:0 20px;}
nav {background:#003366; padding:10px; margin-bottom:20px;}
nav a {color:white; margin-right:15px; text-decoration:none;}
input {width:80%; padding:8px; margin:5px 0;}
button {background:#003366; color:white; padding:10px 20px; border:none; cursor:pointer; border-radius:4px;}
</style></head>
<body>
<nav>
  <a href="/">Guestbook</a>
  <a href="/search">Search</a>
  <a href="/profile">Profile</a>
  <a href="/api/users">API</a>
</nav>
<h1>Search Comments</h1>
<form method="GET" action="/search">
  <input name="q" placeholder="Search..." value="">
  <button type="submit">Search</button>
</form>
"""

SEARCH_RESULTS = """
<p>Results for: QUERY_PLACEHOLDER</p>
"""

SEARCH_FOOTER = """
</body></html>"""

# ================== PROFILE PAGE ====================
PROFILE_HTML = """
<!DOCTYPE html>
<html>
<head><title>Profile - GuestBook Pro</title>
<style>
body {font-family:Arial,sans-serif; max-width:800px; margin:40px auto; padding:0 20px;}
nav {background:#003366; padding:10px; margin-bottom:20px;}
nav a {color:white; margin-right:15px; text-decoration:none;}
input {width:100%; padding:8px; margin:5px 0; box-sizing:border-box;}
button {background:#003366; color:white; padding:10px 20px; border:none; cursor:pointer; border-radius:4px;}
.success {color:green; font-weight:bold;}
</style></head>
<body>
<nav>
  <a href="/">Guestbook</a>
  <a href="/search">Search</a>
  <a href="/profile">Profile</a>
  <a href="/api/users">API</a>
</nav>
<h1>Edit Profile</h1>
MESSAGES
<form method="POST" action="/profile">
  <input type="hidden" name="csrf_token" value="CSRF_TOKEN_VALUE">
  <label>Name:</label>
  <input name="name" value="PROFILE_NAME">
  <label>Email:</label>
  <input name="email" value="PROFILE_EMAIL">
  <button type="submit">Update Profile</button>
</form>
</body></html>"""


# ===================== ROUTES ========================
@app.route("/")
def home():
    return render_template_string(HOME_HTML, comments=comments)

@app.route("/comment", methods=["POST"])
def add_comment():
    author = request.form.get("author", "")
    message = request.form.get("message", "")
    comments.append({"author": author, "message": message})
    return redirect(url_for("home"))

@app.route("/search")
def search():
    q = request.args.get("q", "")
    html = SEARCH_HTML
    if q:
        safe_q = html_module.escape(q)
        html += SEARCH_RESULTS.replace("QUERY_PLACEHOLDER", safe_q)
        matching = [c for c in comments if q.lower() in c["message"].lower()]
        for c in matching:
            html += (f'<div class="comment">'
                     f'<strong>{html_module.escape(c["author"])}</strong>'
                     f'<p>{html_module.escape(c["message"])}</p></div>')
    html += SEARCH_FOOTER
    return make_response(html)

# -- VULNERABLE API: sensitive data exposed via CORS --
@app.route("/api/users")
def api_users():
    return jsonify(users)

# -- VULNERABLE: open redirect, no URL validation --
# @app.route("/redirect")
# def open_redirect():
#     url = request.args.get("url", "/")
#     return redirect(url)


@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "/")
    # Only allow relative paths (no scheme or netloc)
    parsed = urlparse(url)
    if parsed.scheme or parsed.netloc:
        url = "/"  # reject absolute URLs
    return redirect(url)

# @app.route("/profile", methods=["GET", "POST"])
# def update_profile():
#     msg = ""
#     if request.method == "POST":
#         # VULNERABLE: no CSRF token validation
#         profile["name"] = request.form.get("name", "")
#         profile["email"] = request.form.get("email", "")
#         msg = '<p class="success">Profile updated!</p>'
#     html = (PROFILE_HTML
#             .replace("PROFILE_NAME", profile["name"])
#             .replace("PROFILE_EMAIL", profile["email"])
#             .replace("MESSAGES", msg))
#     return html

#FIX VULNERABLE csrf
@app.route("/profile", methods=["GET", "POST"])
def update_profile():
    msg = ""
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        if token != csrf_token:
            return "CSRF token invalid!", 403
        profile["name"] = request.form.get("name", "")
        profile["email"] = request.form.get("email", "")
        msg = '<p class="success">Profile updated!</p>'
    html = (PROFILE_HTML
            .replace("PROFILE_NAME", profile["name"])
            .replace("PROFILE_EMAIL", profile["email"])
            .replace("CSRF_TOKEN_VALUE", csrf_token)
            .replace("MESSAGES", msg))
    return html


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)