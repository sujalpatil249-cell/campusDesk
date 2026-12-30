import os, re, secrets, sqlite3
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CIVIL"]
PER_PAGE = 8

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()

def init_db():
    con = sqlite3.connect(DB)
    fresh = not con.execute("SELECT 1 FROM sqlite_master WHERE name='students'").fetchone()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS students(
        id INTEGER PRIMARY KEY, usn TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        department TEXT NOT NULL, semester INTEGER NOT NULL, email TEXT, phone TEXT);
    """)
    for user, pwd, role in [("admin", "admin123", "admin"), ("student", "student123", "student")]:
        con.execute("INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,?)",
                    (user, generate_password_hash(pwd), role))
    if fresh:  # sample data, added only once
        names = ["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi", "Kiran Naik",
                 "Priya Hegde", "Arjun Shetty", "Meera Rao", "Vikram Jadhav", "Ananya Bhat",
                 "Rahul Gouda", "Pooja Angadi"]
        for i, n in enumerate(names, 1):
            d = DEPTS[i % len(DEPTS)]
            con.execute("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)",
                        (f"2XX23{d[:2]}{i:03}", n, d, (i * 3) % 8 + 1,
                         f"student{i}@college.edu", f"90000000{i:02}"))
    con.commit()
    con.close()

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

app.jinja_env.globals.update(csrf_token=csrf_token, DEPTS=DEPTS)

@app.before_request
def check_csrf():
    if request.method == "POST" and (not session.get("csrf") or request.form.get("csrf") != session["csrf"]):
        abort(400)

def login_required(admin=False):
    def wrap(f):
        @wraps(f)
        def inner(*a, **kw):
            if "user" not in session:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if admin and session["role"] != "admin":
                flash("Only admins can change student records.", "danger")
                return redirect(url_for("view"))
            return f(*a, **kw)
        return inner
    return wrap

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?",
                         (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(user=u["username"], role=u["role"])
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required()
def dashboard():
    total = db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    counts = dict(db().execute("SELECT department,COUNT(*) FROM students GROUP BY department").fetchall())
    sems = dict(db().execute("SELECT semester,COUNT(*) FROM students GROUP BY semester").fetchall())
    return render_template("dashboard.html", total=total,
                           dept_data=[counts.get(d, 0) for d in DEPTS],
                           sem_data=[sems.get(s, 0) for s in range(1, 9)])

@app.route("/students")
@login_required()
def view():
    q = request.args.get("q", "").strip()
    dept = request.args.get("dept", "")
    sem = request.args.get("sem", "")
    where, args = [], []
    if q:
        where.append("(name LIKE ? OR usn LIKE ?)")
        args += [f"%{q}%"] * 2
    if dept:
        where.append("department=?"); args.append(dept)
    if sem:
        where.append("semester=?"); args.append(sem)
    clause = " WHERE " + " AND ".join(where) if where else ""
    count = db().execute("SELECT COUNT(*) FROM students" + clause, args).fetchone()[0]
    pages = max(1, -(-count // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute(f"SELECT * FROM students{clause} ORDER BY usn LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("view.html", students=rows, q=q, dept=dept, sem=sem,
                           page=page, pages=pages, count=count)

def read_form():
    s = {k: request.form.get(k, "").strip()
         for k in ("usn", "name", "department", "semester", "email", "phone")}
    s["usn"] = s["usn"].upper()
    ok = (re.fullmatch(r"[A-Z0-9]{5,15}", s["usn"]) and s["name"]
          and s["department"] in DEPTS and s["semester"] in list("12345678")
          and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s["email"])
          and re.fullmatch(r"\d{10}", s["phone"]))
    return s, bool(ok)

def save(sql, args, message):
    try:
        db().execute(sql, args)
        db().commit()
        flash(message, "success")
        return True
    except sqlite3.IntegrityError:
        flash("That USN already exists.", "danger")
        return False

def get_student(sid):
    return db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone() or abort(404)

@app.route("/add", methods=["GET", "POST"])
@login_required(admin=True)
def add():
    s = {}
    if request.method == "POST":
        s, ok = read_form()
        if not ok:
            flash("Check the fields: USN is 5-15 letters/digits, phone is 10 digits.", "danger")
        elif save("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)",
                  list(s.values()), "Student added."):
            return redirect(url_for("view"))
    return render_template("add.html", s=s)

@app.route("/update/<int:sid>", methods=["GET", "POST"])
@login_required(admin=True)
def update(sid):
    s = get_student(sid)
    if request.method == "POST":
        s, ok = read_form()
        if not ok:
            flash("Check the fields: USN is 5-15 letters/digits, phone is 10 digits.", "danger")
        elif save("UPDATE students SET usn=?,name=?,department=?,semester=?,email=?,phone=? WHERE id=?",
                  list(s.values()) + [sid], "Student updated."):
            return redirect(url_for("view"))
    return render_template("update.html", s=s)

@app.route("/delete/<int:sid>", methods=["GET", "POST"])
@login_required(admin=True)
def delete(sid):
    s = get_student(sid)
    if request.method == "POST":
        save("DELETE FROM students WHERE id=?", (sid,), "Student deleted.")
        return redirect(url_for("view"))
    return render_template("delete.html", s=s)

init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")