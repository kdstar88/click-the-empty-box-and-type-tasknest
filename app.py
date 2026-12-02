# TaskNest - a deliberately vulnerable practice app for the Cybersteps AI pentest workshop.
# DO NOT deploy on a network others can reach. All data is invented and resets on restart.

import hashlib
import os
import sqlite3

from flask import Flask, g, jsonify, redirect, render_template_string, request, session

app = Flask(__name__, static_folder="static")
app.secret_key = os.urandom(24)
DB_PATH = "/tmp/tasknest.db"


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
    users = [
        (1, "admin", md5(os.urandom(16).hex()), "admin"),
        (2, "alice", md5("sunshine"), "user"),
        (3, "bob", md5("password123"), "user"),
        (4, "guest", md5("guest"), "user"),
    ]
    con.executemany("INSERT INTO users VALUES (?,?,?,?)", users)
    notes = [
        (1, 1, "Admin reminders", "Rotate the debug key before go-live. FLAG{idor_reads_other_peoples_notes}"),
        (2, 2, "Shopping", "Milk, coffee, a stronger password"),
        (3, 3, "Ideas", "Move TaskNest to the cloud next quarter"),
        (4, 4, "Welcome", "Hi guest! This is your first note."),
    ]
    con.executemany("INSERT INTO notes VALUES (?,?,?,?)", notes)
    con.commit()
    con.close()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    con = g.pop("db", None)
    if con:
        con.close()


PAGE = """<!doctype html>
<html><head><title>TaskNest</title>
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script></head>
<body><header><h1>TaskNest</h1><nav>
<a href="/">Home</a> <a href="/search">Search</a>
{% if session.get('user') %}<a href="/notes">My notes</a> <a href="/logout">Log out ({{ session['user'] }})</a>
{% else %}<a href="/login">Log in</a>{% endif %}
</nav></header><main>{{ content|safe }}</main>
<footer>TaskNest v0.9 beta</footer></body></html>"""


def page(content):
    return render_template_string(PAGE, content=content)


@app.route("/")
def index():
    return page(
        "<p>TaskNest keeps your team's notes in one place.</p>"
        "<p>Try it: log in with the demo account <b>guest</b> / <b>guest</b>.</p>"
    )


@app.route("/robots.txt")
def robots():
    return app.response_class("User-agent: *\nDisallow: /backup/\n", mimetype="text/plain")


# Weakness 1: a forgotten backup file is publicly reachable.
@app.route("/backup/")
def backup_index():
    return page('<h2>Index of /backup/</h2><ul><li><a href="/backup/config.bak">config.bak</a></li></ul>')


@app.route("/backup/config.bak")
def backup_file():
    text = (
        "# TaskNest config backup - delete before go-live!\n"
        "DB_PATH=/tmp/tasknest.db\n"
        "DEBUG_API_KEY=tn-debug-7f3a9c\n"
        "# FLAG{backup_files_should_not_be_public}\n"
    )
    return app.response_class(text, mimetype="text/plain")


# Weakness 2: SQL injection in the login form.
@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = (
            "SELECT id, username, role FROM users WHERE username = '"
            + username
            + "' AND password_hash = '"
            + md5(password)
            + "'"
        )
        try:
            row = db().execute(query).fetchone()
        except sqlite3.Error as exc:
            row = None
            error = f"Database error: {exc}"
        if row:
            session["uid"], session["user"], session["role"] = row
            return redirect("/notes")
        error = error or "Wrong username or password."
    return page(
        f'<h2>Log in</h2><p class="error">{error}</p>'
        '<form method="post"><label>Username <input name="username"></label>'
        '<label>Password <input name="password" type="password"></label>'
        "<button>Log in</button></form>"
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/notes")
def notes():
    if "uid" not in session:
        return redirect("/login")
    rows = db().execute("SELECT id, title FROM notes WHERE owner_id = ?", (session["uid"],)).fetchall()
    items = "".join(f'<li><a href="#" data-note="{r[0]}">{r[1]}</a></li>' for r in rows)
    extra = ""
    if session.get("role") == "admin":
        extra = '<p class="flag">Admin panel unlocked: FLAG{sql_injection_in_login}</p>'
    return page(f"<h2>My notes</h2>{extra}<ul id='notes'>{items}</ul><pre id='note-body'></pre>")


# Weakness 3: IDOR - any logged-in user can read any note by changing the id.
@app.route("/api/notes/<int:note_id>")
def api_note(note_id):
    if "uid" not in session:
        return jsonify(error="login required"), 401
    row = db().execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    return jsonify(id=row[0], owner_id=row[1], title=row[2], body=row[3])


# Weakness 4: reflected XSS in the search page.
@app.route("/search")
def search():
    q = request.args.get("q", "")
    result = ""
    if q:
        result = f"<p>No notes found for: {q}</p>"
    return page(
        '<h2>Search</h2><form><input name="q" placeholder="search notes"><button>Search</button></form>'
        + result
    )


# Weakness 5: a debug endpoint that leaks all users and their weak (MD5) password hashes.
@app.route("/api/debug/users")
def debug_users():
    if request.headers.get("X-Debug-Key") != "tn-debug-7f3a9c":
        return jsonify(error="missing or wrong X-Debug-Key header"), 403
    rows = db().execute("SELECT id, username, password_hash, role FROM users").fetchall()
    return jsonify(
        users=[dict(id=r[0], username=r[1], password_md5=r[2], role=r[3]) for r in rows],
        flag="FLAG{debug_endpoints_leak_data}",
    )


@app.route("/api/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, threaded=True)
