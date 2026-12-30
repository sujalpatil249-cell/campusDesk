import os, secrets, sqlite3
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 6

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT,
  status TEXT CHECK(status IN ('Active','Inactive')));
CREATE TABLE IF NOT EXISTS foods(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  category_id INTEGER NOT NULL REFERENCES categories(id), price REAL CHECK(price>0),
  status TEXT CHECK(status IN ('Available','Sold Out')));
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL,
  email TEXT, city TEXT);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customers(id), food_id INTEGER NOT NULL REFERENCES foods(id),
  quantity INTEGER CHECK(quantity>0), price REAL, total REAL,
  status TEXT CHECK(status IN ('Pending','Preparing','Delivered','Cancelled')),
  created TEXT DEFAULT (date('now','localtime')));
"""

# url name: (table, list query, searchable columns, filter column, form fields)
E = {
 "food": ("foods", "SELECT f.*,c.name category FROM foods f JOIN categories c ON c.id=f.category_id",
          ["name", "category"], "category", ["name", "category_id", "price", "status"]),
 "category": ("categories", "SELECT * FROM categories", ["name", "description"], "status",
          ["name", "description", "status"]),
 "customer": ("customers", "SELECT * FROM customers", ["name", "phone", "email"], "city",
          ["name", "phone", "email", "city"]),
 "order": ("orders", "SELECT o.*,c.name customer,f.name food FROM orders o "
           "JOIN customers c ON c.id=o.customer_id JOIN foods f ON f.id=o.food_id",
          ["customer", "food"], "status", ["customer_id", "food_id", "quantity", "status"]),
}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def init_db():
    with app.app_context():
        c = db()
        c.executescript(SCHEMA)
        if c.execute("SELECT 1 FROM users").fetchone():
            return
        for u, p, r in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
            c.execute("INSERT INTO users VALUES(NULL,?,?,?)", (u, generate_password_hash(p), r))
        for n, d in [("Pizza", "Wood-fired classics"), ("Burgers", "Juicy and loaded"),
                     ("Indian", "Rich regional flavours"), ("Desserts", "Sweet finishes"), ("Drinks", "Chilled refreshers")]:
            c.execute("INSERT INTO categories VALUES(NULL,?,?,'Active')", (n, d))
        foods = [("Margherita", 1, 249), ("Farmhouse Pizza", 1, 329), ("Veg Burger", 2, 129), ("Chicken Burger", 2, 179),
                 ("Paneer Tikka", 3, 229), ("Chicken Biryani", 3, 269), ("Masala Dosa", 3, 99), ("Gulab Jamun", 4, 79),
                 ("Brownie", 4, 119), ("Cold Coffee", 5, 109), ("Lime Soda", 5, 59)]
        c.executemany("INSERT INTO foods VALUES(NULL,?,?,?,'Available')", foods)
        people = ["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi", "Kabir Khan", "Meera Nair", "Vikram Rao"]
        for i, n in enumerate(people):
            c.execute("INSERT INTO customers VALUES(NULL,?,?,?,?)", (n, f"900000000{i}",
                      n.split()[0].lower() + "@example.com", ["Belagavi", "Hubballi", "Pune"][i % 3]))
        for i in range(24):
            food, qty = i * 5 % 11, i % 3 + 1
            price = foods[food][2]
            status = ["Delivered", "Delivered", "Preparing", "Pending", "Delivered", "Cancelled"][i % 6]
            c.execute("INSERT INTO orders VALUES(NULL,?,?,?,?,?,?,date('now','localtime',?))",
                      (i % 7 + 1, food + 1, qty, price, price * qty, status, f"-{i % 7} day"))
        c.commit()

def can(e):
    return session.get("role") == "admin" or e in ("customer", "order")

def token():
    return session.setdefault("csrf", secrets.token_hex(16))

app.jinja_env.globals.update(can=can, token=token)

@app.before_request
def guard():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400)
    if "user" not in session and request.endpoint not in ("login", "static"):
        return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(user=u["username"], role=u["role"])
            return redirect(url_for("home"))
        flash("Invalid username or password")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
def home():
    foods = db().execute(E["food"][1] + " WHERE f.status='Available' ORDER BY f.id LIMIT 6").fetchall()
    return render_template("home.html", foods=foods)

@app.route("/dashboard")
def dashboard():
    q = lambda s: db().execute(s).fetchall()
    stats = {n: q(f"SELECT COUNT(*) FROM {v[0]}")[0][0] for n, v in zip(
             ["Foods", "Categories", "Customers", "Orders"], E.values())}
    stats["Revenue ₹"] = q("SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='Cancelled'")[0][0]
    join = "FROM orders o JOIN foods f ON f.id=o.food_id JOIN categories c ON c.id=f.category_id WHERE o.status!='Cancelled' "
    charts = [(title, kind, [r[0] for r in rows], [r[1] for r in rows]) for title, kind, rows in [
        ("Daily revenue (₹)", "line", q("SELECT created,SUM(total) FROM orders WHERE status!='Cancelled' GROUP BY created ORDER BY created")),
        ("Order status", "doughnut", q("SELECT status,COUNT(*) FROM orders GROUP BY status")),
        ("Revenue by category (₹)", "bar", q("SELECT c.name,SUM(o.total) " + join + "GROUP BY c.id")),
        ("Top 5 foods (quantity)", "bar", q("SELECT f.name,SUM(o.quantity) n " + join + "GROUP BY f.id ORDER BY n DESC LIMIT 5"))]]
    return render_template("dashboard.html", stats=stats, charts=charts)

@app.route("/<e>")
def view(e):
    if e not in E: abort(404)
    _, sql, search, col, _ = E[e]
    q, f = request.args.get("q", "").strip(), request.args.get("f", "")
    where = "(" + " OR ".join(f"{s} LIKE ?" for s in search) + ")"
    args = [f"%{q}%"] * len(search)
    if f:
        where += f" AND {col}=?"
        args.append(f)
    base = f"FROM ({sql}) WHERE {where}"
    total = db().execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute(f"SELECT * {base} ORDER BY id DESC LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    filters = [r[0] for r in db().execute(f"SELECT DISTINCT {col} FROM ({sql}) ORDER BY 1") if r[0]]
    return render_template(f"{e}_view.html", e=e, rows=rows, q=q, f=f, page=page, pages=pages,
                           total=total, filters=filters)

@app.route("/<e>/add", methods=["GET", "POST"])
@app.route("/<e>/edit/<int:id>", methods=["GET", "POST"])
def form(e, id=None):
    if e not in E: abort(404)
    if not can(e): abort(403)
    table, fields = E[e][0], E[e][4]
    old = db().execute(f"SELECT * FROM {table} WHERE id=?", (id,)).fetchone() if id else None
    if id and not old: abort(404)
    if request.method == "POST":
        try:
            data = {k: request.form[k].strip() for k in fields}
            if any(not data[k] for k in fields if k not in ("email", "description")):
                raise ValueError
            if e == "food":
                data["price"] = float(data["price"])
            if e == "order":
                data["quantity"] = int(data["quantity"])
                if old and str(old["food_id"]) == data["food_id"]:
                    data["price"] = old["price"]  # keep the price originally charged
                else:
                    food = db().execute("SELECT * FROM foods WHERE id=? AND status='Available'",
                                        (data["food_id"],)).fetchone()
                    if not food: raise ValueError
                    data["price"] = food["price"]
                data["total"] = data["price"] * data["quantity"]
            if id:
                sql = f"UPDATE {table} SET {','.join(k + '=?' for k in data)} WHERE id=?"
                vals = [*data.values(), id]
            else:
                sql = f"INSERT INTO {table}({','.join(data)}) VALUES({','.join('?' * len(data))})"
                vals = list(data.values())
            with db():
                db().execute(sql, vals)
            flash("Saved successfully")
            return redirect(url_for("view", e=e))
        except (ValueError, sqlite3.IntegrityError):
            flash("Please check the values (duplicates and sold-out items are not allowed)")
    status = {"food": ["Available", "Sold Out"], "category": ["Active", "Inactive"],
              "order": ["Pending", "Preparing", "Delivered", "Cancelled"]}.get(e, [])
    pick = lambda s: [tuple(r) for r in db().execute(s)]
    opts = {"status": [(s, s) for s in status],
            "category_id": pick("SELECT id,name FROM categories"),
            "customer_id": pick("SELECT id,name FROM customers"),
            "food_id": pick("SELECT id,name||' - ₹'||price||' ('||status||')' FROM foods")}
    row = request.form if request.method == "POST" else old or {}
    return render_template(f"{e}_add.html", e=e, id=id, row=row, opts=opts)

@app.post("/<e>/delete/<int:id>")
def delete(e, id):
    if e not in E: abort(404)
    if not can(e): abort(403)
    try:
        with db():
            db().execute(f"DELETE FROM {E[e][0]} WHERE id=?", (id,))
        flash("Record deleted")
    except sqlite3.IntegrityError:
        flash("Cannot delete: other records depend on this one")
    return redirect(url_for("view", e=e))

init_db()
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")