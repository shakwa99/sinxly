import os
import sqlite3
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash

APP_SECRET = os.environ.get("SINXLY_SECRET", "dev-change-this-secret-in-production")
DB_PATH = os.environ.get("SINXLY_DB_PATH", os.path.join(os.path.dirname(__file__), "sinxly.db"))

app = Flask(__name__)
app.config["SECRET_KEY"] = APP_SECRET


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        db_dir = os.path.dirname(DB_PATH)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            is_approved INTEGER NOT NULL DEFAULT 0,
            can_post INTEGER NOT NULL DEFAULT 1,
            can_trade INTEGER NOT NULL DEFAULT 1,
            is_banned INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS listings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            price TEXT,
            target_username TEXT,
            status TEXT NOT NULL DEFAULT 'open',
            created_at TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            rater_id INTEGER NOT NULL,
            rated_user_id INTEGER NOT NULL,
            stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5),
            comment TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (listing_id) REFERENCES listings(id) ON DELETE CASCADE,
            FOREIGN KEY (rater_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (rated_user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )
    cur = db.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    if cur.fetchone() is None:
        db.execute(
            "INSERT INTO users (username, password_hash, is_admin, is_approved, created_at) "
            "VALUES (?, ?, 1, 1, ?)",
            ("admin", generate_password_hash("admin"), datetime.now(timezone.utc).isoformat()),
        )
    db.commit()
    db.close()


# Ensure tables exist even when started via gunicorn / WSGI
init_db()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            flash("You do not have permission.", "error")
            return redirect(url_for("index"))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.context_processor
def inject_user():
    return {"current_user": current_user()}


def avg_rating(user_id):
    row = get_db().execute(
        "SELECT AVG(stars) as avg_s, COUNT(*) as cnt FROM ratings WHERE rated_user_id = ?",
        (user_id,),
    ).fetchone()
    if row and row["cnt"]:
        return round(row["avg_s"], 1), row["cnt"]
    return None, 0


# ---------------------------------------------------------------------------
# Routes - auth
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("You must enter a username and password.", "error")
            return redirect(url_for("register"))
        db = get_db()
        exists = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            flash("This username is already taken.", "error")
            return redirect(url_for("register"))
        cur = db.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat()),
        )
        db.commit()
        new_user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        session["user_id"] = new_user["id"]
        session["username"] = new_user["username"]
        session["is_admin"] = bool(new_user["is_admin"])
        flash("Account created successfully, welcome!", "success")
        return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Wrong username or password.", "error")
            return redirect(url_for("login"))
        if user["is_banned"]:
            flash("This account has been suspended.", "error")
            return redirect(url_for("login"))
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["is_admin"] = bool(user["is_admin"])
        flash("Welcome back!", "success")
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Routes - public
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    db = get_db()
    listings = db.execute(
        "SELECT l.*, u.username as owner_name FROM listings l "
        "JOIN users u ON u.id = l.owner_id "
        "ORDER BY l.created_at DESC"
    ).fetchall()
    enriched = []
    for l in listings:
        avg_s, cnt = avg_rating(l["owner_id"])
        enriched.append({"listing": l, "avg": avg_s, "count": cnt})
    return render_template("index.html", listings=enriched)


@app.route("/user/<username>")
def user_profile(username):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        flash("User not found.", "error")
        return redirect(url_for("index"))
    avg_s, cnt = avg_rating(user["id"])
    reviews = db.execute(
        "SELECT r.*, u.username as rater_name FROM ratings r "
        "JOIN users u ON u.id = r.rater_id WHERE r.rated_user_id = ? "
        "ORDER BY r.created_at DESC",
        (user["id"],),
    ).fetchall()
    return render_template("profile.html", profile=user, avg=avg_s, count=cnt, reviews=reviews)


# ---------------------------------------------------------------------------
# Routes - listings
# ---------------------------------------------------------------------------
@app.route("/listings/new", methods=["GET", "POST"])
@login_required
def new_listing():
    user = current_user()
    if not user["can_post"]:
        flash("You are not allowed to create listings.", "error")
        return redirect(url_for("index"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        price = request.form.get("price", "").strip()
        target_username = request.form.get("target_username", "").strip()
        if not title or not description:
            flash("You must enter a title and description.", "error")
            return redirect(url_for("new_listing"))
        db = get_db()
        db.execute(
            "INSERT INTO listings (owner_id, title, description, price, target_username, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user["id"], title, description, price, target_username, datetime.now(timezone.utc).isoformat()),
        )
        db.commit()
        flash("Listing created successfully.", "success")
        return redirect(url_for("index"))
    return render_template("new_listing.html")


@app.route("/listings/<int:listing_id>/delete", methods=["POST"])
@login_required
def delete_listing(listing_id):
    db = get_db()
    listing = db.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    if not listing:
        flash("Listing not found.", "error")
        return redirect(url_for("index"))
    user = current_user()
    if listing["owner_id"] != user["id"] and not user["is_admin"]:
        flash("You do not have permission to delete this listing.", "error")
        return redirect(url_for("index"))
    db.execute("DELETE FROM listings WHERE id = ?", (listing_id,))
    db.commit()
    flash("Listing deleted.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Routes - ratings
# ---------------------------------------------------------------------------
@app.route("/listings/<int:listing_id>/rate", methods=["GET", "POST"])
@login_required
def rate_listing(listing_id):
    db = get_db()
    listing = db.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    if not listing:
        flash("Listing not found.", "error")
        return redirect(url_for("index"))
    rater = current_user()
    rated_user_id = listing["owner_id"]
    if rated_user_id == rater["id"]:
        flash("You cannot rate yourself.", "error")
        return redirect(url_for("index"))
    if request.method == "POST":
        try:
            stars = int(request.form.get("stars", 0))
        except (TypeError, ValueError):
            stars = 0
        comment = request.form.get("comment", "").strip()
        if stars < 1 or stars > 5:
            flash("Rating must be between 1 and 5.", "error")
            return redirect(url_for("rate_listing", listing_id=listing_id))
        db.execute(
            "INSERT INTO ratings (listing_id, rater_id, rated_user_id, stars, comment, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (listing_id, rater["id"], rated_user_id, stars, comment, datetime.now(timezone.utc).isoformat()),
        )
        db.commit()
        flash("Thanks for your rating.", "success")
        owner = db.execute("SELECT username FROM users WHERE id = ?", (rated_user_id,)).fetchone()
        target = (listing["target_username"] or "").strip()
        redirect_user = target or (owner["username"] if owner else "")
        if redirect_user:
            return redirect(url_for("user_profile", username=redirect_user))
        return redirect(url_for("index"))
    return render_template("rate.html", listing=listing)


# ---------------------------------------------------------------------------
# Routes - admin dashboard
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    users = db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    listings = db.execute(
        "SELECT l.*, u.username as owner_name FROM listings l "
        "JOIN users u ON u.id = l.owner_id ORDER BY l.created_at DESC"
    ).fetchall()
    return render_template("admin.html", users=users, listings=listings)


@app.route("/admin/users/<int:user_id>/toggle_admin", methods=["POST"])
@admin_required
def toggle_admin(user_id):
    db = get_db()
    db.execute("UPDATE users SET is_admin = 1 - is_admin WHERE id = ?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/toggle_approved", methods=["POST"])
@admin_required
def toggle_approved(user_id):
    db = get_db()
    db.execute("UPDATE users SET is_approved = 1 - is_approved WHERE id = ?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/toggle_ban", methods=["POST"])
@admin_required
def toggle_ban(user_id):
    db = get_db()
    db.execute("UPDATE users SET is_banned = 1 - is_banned WHERE id = ?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/toggle_can_post", methods=["POST"])
@admin_required
def toggle_can_post(user_id):
    db = get_db()
    db.execute("UPDATE users SET can_post = 1 - can_post WHERE id = ?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/toggle_can_trade", methods=["POST"])
@admin_required
def toggle_can_trade(user_id):
    db = get_db()
    db.execute("UPDATE users SET can_trade = 1 - can_trade WHERE id = ?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    flash("User deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/listings/<int:listing_id>/delete", methods=["POST"])
@admin_required
def admin_delete_listing(listing_id):
    db = get_db()
    db.execute("DELETE FROM listings WHERE id = ?", (listing_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="0.0.0.0", port=5000)
