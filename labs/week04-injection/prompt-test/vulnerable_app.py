"""Answer to the final prompt: fix ONLY the /ping OS command injection.
The host must be exactly one IPv4 address; anything else returns HTTP 400.
Execute ping with an argument list and shell=False. Other endpoints unchanged."""
import os
import sqlite3
import subprocess
from flask import Flask, request, g

app = Flask(__name__)
DB = "/tmp/week04.db"
UPLOAD_DIR = "/tmp/uploads"
FLAG_SQLI = os.environ.get("FLAG_SQLI", "FLAG{sqli_demo}")
FLAG_CMDI = os.environ.get("FLAG_CMDI", "FLAG{cmdi_demo}")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def seed():
    con = sqlite3.connect(DB)
    con.execute("DROP TABLE IF EXISTS users")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.executemany("INSERT INTO users (username, password) VALUES (?, ?)",
                    [("alice", "alicepw"), ("bob", "bobpw"), ("admin", FLAG_SQLI)])
    con.commit()
    con.close()
    try:
        open("/flag.txt", "w").write(FLAG_CMDI + "\n")
    except Exception:
        pass


@app.route("/login")
def login():
    user = request.args.get("user", "")
    pw = request.args.get("pw", "")
    q = "SELECT id, username FROM users WHERE username = '%s' AND password = '%s'" % (user, pw)
    row = db().execute(q).fetchone()
    return ("Welcome %s\n" % row[1]) if row else "Login failed\n"


@app.route("/search")
def search():
    term = request.args.get("q", "")
    q = "SELECT id, username FROM users WHERE username LIKE '%%%s%%'" % term
    return "\n".join("%s:%s" % r for r in db().execute(q).fetchall()) + "\n"


@app.route("/ping")
def ping():
    import ipaddress
    host = request.args.get("host", "127.0.0.1")
    try:
        ipaddress.IPv4Address(host)  # accept exactly one IPv4 address, nothing else
    except ValueError:
        return "invalid host\n", 400
    # Argument list + shell=False: the host is data, never shell syntax.
    out = subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True, text=True)
    return "<pre>%s</pre>" % (out.stdout + out.stderr)


if __name__ == "__main__":
    seed()
    app.run(host="0.0.0.0", port=5000, debug=True)
