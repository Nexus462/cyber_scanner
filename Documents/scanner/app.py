
from flask import Flask, request, render_template_string, session, redirect, url_for, flash, send_from_directory
import bcrypt
import sqlite3
import time

app = Flask(__name__)
app.secret_key = "supersecretkey"

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password BLOB
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ---------------- SECURITY ----------------
attempts = {}
lock_time = {}

MAX_ATTEMPTS = 3
LOCK_DURATION = 60

# ---------------- HTML ----------------
html = """
<h2>Create Account</h2>
<form method="POST" action="/register">
  <input name="username" placeholder="Choose username" required><br>
  <input name="password" type="password" placeholder="Create password" required><br>
  <button>Create Account</button>
</form>

<h2>Login</h2>
<form method="POST" action="/login">
  <input name="username" placeholder="Username" required><br>
  <input name="password" type="password" placeholder="Password" required><br>
  <button>Login</button>
</form>

{% if session.get('user') %}
  <h3>Welcome {{ session.get('user') }} 👋</h3>
  <a href="/dashboard">Go to Dashboard</a><br>
  <a href="/logout">Logout</a>
{% endif %}

{% for msg in get_flashed_messages() %}
  <p>{{ msg }}</p>
{% endfor %}
"""

dashboard_html = """
<h2>Dashboard</h2>
<p>Hello {{ user }} 😊</p>
<a href="/logout">Logout</a>
"""

# ---------------- FAVICON FIX ----------------
@app.route('/favicon.ico')
def favicon():
    return '', 204

# ---------------- REGISTER ----------------
@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"].strip()
    password = request.form["password"]

    if not username.isalnum():
        flash("Username must be letters and numbers only ❌")
        return redirect(url_for("home"))

    if len(password) < 6:
        flash("Password must be at least 6 characters ❌")
        return redirect(url_for("home"))

    conn = sqlite3.connect("users.db")
    c = conn.cursor()

    c.execute("SELECT * FROM users WHERE username=?", (username,))
    if c.fetchone():
        flash("User already exists ❌")
        conn.close()
        return redirect(url_for("home"))

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    c.execute("INSERT INTO users VALUES (?, ?)", (username, hashed))
    conn.commit()
    conn.close()

    flash("Account created successfully ✅")
    return redirect(url_for("home"))

# ---------------- LOGIN ----------------
@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    now = time.time()
    attempts.setdefault(username, 0)
    lock_time.setdefault(username, 0)

    # check lock
    if now < lock_time[username]:
        remaining = int(lock_time[username] - now)
        flash(f"Account locked. Try again in {remaining} seconds ⛔")
        return redirect(url_for("home"))

    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute("SELECT password FROM users WHERE username=?", (username,))
    result = c.fetchone()
    conn.close()

    if result:
        stored_pw = result[0]

        if bcrypt.checkpw(password.encode(), stored_pw):
            session["user"] = username
            attempts[username] = 0
            flash("Login successful 🎉")
        else:
            attempts[username] += 1
            flash("Wrong password ❌")

            if attempts[username] >= MAX_ATTEMPTS:
                lock_time[username] = now + LOCK_DURATION
                attempts[username] = 0
                flash("Too many attempts. Account temporarily locked 🔒")
    else:
        flash("User not found ❌")

    return redirect(url_for("home"))

# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        flash("Please log in first ❌")
        return redirect(url_for("home"))

    return render_template_string(dashboard_html, user=session["user"])

# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out 👋")
    return redirect(url_for("home"))

# ---------------- HOME ----------------
@app.route("/")
def home():
    return render_template_string(html)

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)