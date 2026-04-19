"""
Snapchat Login Clone - Flask Backend
Run on Termux:
    pkg install python
    pip install flask
    python app.py
Then open http://localhost:5000 in your browser.
"""
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import json
import os
import hashlib
import secrets
from datetime import datetime

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# Simple JSON-file based storage (works great on Termux, no DB required)
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.json")


def load_users():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return []


def save_users(users):
    with open(DATA_FILE, "w") as f:
        json.dump(users, f, indent=2)


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# ------------------ Routes ------------------

@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("home"))
    return redirect(url_for("login"))


@app.route("/accounts/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            error = "Please fill in both fields."
        else:
            users = load_users()
            hashed = hash_password(password)
            matched = next(
                (
                    u for u in users
                    if (u["username"] == identifier or u["email"] == identifier)
                    and u["password"] == hashed
                ),
                None,
            )
            if matched:
                session["user"] = matched["username"]
                return redirect(url_for("home"))
            error = "The credentials you entered don't match any account."

    return render_template("login.html", error=error)


@app.route("/accounts/signup", methods=["GET", "POST"])
def signup():
    errors = {}
    form_data = {"first_name": "", "last_name": "", "username": "", "email": ""}

    if request.method == "POST":
        form_data = {
            "first_name": request.form.get("first_name", "").strip(),
            "last_name": request.form.get("last_name", "").strip(),
            "username": request.form.get("username", "").strip(),
            "email": request.form.get("email", "").strip(),
        }
        password = request.form.get("password", "")

        if not form_data["first_name"]:
            errors["first_name"] = "First name is required."
        if not form_data["last_name"]:
            errors["last_name"] = "Last name is required."
        if not form_data["username"] or len(form_data["username"]) < 3:
            errors["username"] = "Username must be at least 3 characters."
        if "@" not in form_data["email"] or "." not in form_data["email"]:
            errors["email"] = "Enter a valid email address."
        if len(password) < 6:
            errors["password"] = "Password must be at least 6 characters."

        users = load_users()
        if not errors:
            if any(u["username"] == form_data["username"] for u in users):
                errors["username"] = "That username is already taken."
            elif any(u["email"] == form_data["email"] for u in users):
                errors["email"] = "An account with that email already exists."

        if not errors:
            users.append({
                **form_data,
                "password": hash_password(password),
                "created_at": datetime.utcnow().isoformat(),
            })
            save_users(users)
            flash("Account created! You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template("signup.html", errors=errors, form=form_data)


@app.route("/accounts/password_reset", methods=["GET", "POST"])
def forgot():
    sent = False
    error = None
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if "@" not in email or "." not in email:
            error = "Please enter a valid email address."
        else:
            # In a real app: send reset email here.
            sent = True
    return render_template("forgot.html", sent=sent, error=error, email=email)


@app.route("/home")
def home():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("home.html", username=session["user"])


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


# JSON API (optional)
@app.route("/api/users", methods=["GET"])
def api_users():
    users = load_users()
    # never expose passwords
    return jsonify([{k: v for k, v in u.items() if k != "password"} for u in users])


if __name__ == "__main__":
    # host=0.0.0.0 so it's reachable from your phone browser on Termux
    app.run(host="0.0.0.0", port=5000, debug=True)
