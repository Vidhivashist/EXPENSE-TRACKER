import calendar, csv, io, os, re, secrets, sqlite3, time
from datetime import date
from functools import wraps

from flask import Flask, Response, g, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

DB = "expenses.db"
DEFAULT_CATEGORIES = ["Food", "Transport", "Housing", "Bills", "Shopping", "Health", "Fun", "Other"]

app = Flask(__name__, static_folder="static", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "change-me-before-deploying")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, shop_mode INTEGER DEFAULT 0, savings_goal REAL DEFAULT 0, token TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            description TEXT NOT NULL, amount REAL NOT NULL CHECK(amount > 0), category TEXT NOT NULL,
            spent_on TEXT NOT NULL, source TEXT DEFAULT 'manual');
        CREATE TABLE IF NOT EXISTS savings(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0), saved_on TEXT NOT NULL, note TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS budgets(user_id INTEGER NOT NULL, category TEXT NOT NULL,
            limit_amount REAL NOT NULL, PRIMARY KEY(user_id, category));
        CREATE TABLE IF NOT EXISTS income(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0), received_on TEXT NOT NULL, source TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS recurring(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            description TEXT NOT NULL, amount REAL NOT NULL CHECK(amount > 0), category TEXT NOT NULL,
            day INTEGER NOT NULL CHECK(day BETWEEN 1 AND 31), next_month TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            name TEXT NOT NULL, UNIQUE(user_id, name));
        """)


def login_required(f):
    @wraps(f)
    def wrap(*a, **k):
        if "uid" not in session:
            return jsonify(error="Log in to continue."), 401
        return f(*a, **k)
    return wrap


def uid():
    return session["uid"]


def parse_amount(v):
    try:
        a = round(float(v), 2)
    except (TypeError, ValueError):
        return None
    return a if 0 < a < 1e12 else None


def clean_date(v):
    try:
        return date.fromisoformat(v or date.today().isoformat()).isoformat()
    except (TypeError, ValueError):
        return None


def month_arg():
    m = request.args.get("month") or date.today().isoformat()[:7]
    return m if re.fullmatch(r"\d{4}-\d{2}", m) else None


FAILED = {}  # (username, ip) -> [failed attempts, window start]


def too_many(key):
    rec = FAILED.get(key)
    if rec and time.time() - rec[1] > 600:
        FAILED.pop(key, None)
        return False
    return bool(rec and rec[0] >= 5)


def user_categories():
    rows = db().execute("SELECT name FROM categories WHERE user_id=? ORDER BY id", (uid(),)).fetchall()
    if not rows:  # first use: give the account the default list
        db().executemany("INSERT OR IGNORE INTO categories(user_id, name) VALUES(?,?)", [(uid(), c) for c in DEFAULT_CATEGORIES])
        db().commit()
        return list(DEFAULT_CATEGORIES)
    return [r["name"] for r in rows]


def apply_recurring(conn, user_id):
    """Add any recurring expenses that have come due since this last ran."""
    today = date.today()
    for r in conn.execute("SELECT * FROM recurring WHERE user_id=?", (user_id,)).fetchall():
        y, m = int(r["next_month"][:4]), int(r["next_month"][5:])
        while True:
            due = date(y, m, min(r["day"], calendar.monthrange(y, m)[1]))
            if due > today:
                break
            ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
            claimed = conn.execute("UPDATE recurring SET next_month=? WHERE id=? AND next_month=?",
                                   (f"{ny:04d}-{nm:02d}", r["id"], f"{y:04d}-{m:02d}")).rowcount
            if not claimed:  # another request already added this one
                break
            conn.execute("INSERT INTO expenses(user_id, description, amount, category, spent_on, source) VALUES(?,?,?,?,?,'recurring')",
                         (user_id, r["description"], r["amount"], r["category"], due.isoformat()))
            conn.commit()
            y, m = ny, nm


# ---------- auth ----------
@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


def credentials():
    d = request.get_json(silent=True) or {}
    return str(d.get("username", "")).strip().lower(), str(d.get("password", ""))


@app.post("/api/register")
def register():
    name, pw = credentials()
    if len(name) < 3 or len(pw) < 6:
        return jsonify(error="Username needs 3+ characters and password 6+."), 400
    try:
        cur = db().execute("INSERT INTO users(username, password_hash, token) VALUES(?,?,?)",
                           (name, generate_password_hash(pw), secrets.token_urlsafe(24)))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username is taken."), 409
    session["uid"] = cur.lastrowid
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    name, pw = credentials()
    key = (name, request.remote_addr)
    if too_many(key):
        return jsonify(error="Too many failed attempts. Try again in 10 minutes."), 429
    u = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
    if not u or not check_password_hash(u["password_hash"], pw):
        FAILED.setdefault(key, [0, time.time()])[0] += 1
        return jsonify(error="Wrong username or password."), 401
    FAILED.pop(key, None)
    session["uid"] = u["id"]
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    session.clear()
    return "", 204


@app.get("/api/me")
@login_required
def me():
    u = db().execute("SELECT username, shop_mode, savings_goal FROM users WHERE id=?", (uid(),)).fetchone()
    return jsonify(**dict(u), categories=user_categories())


@app.patch("/api/me")
@login_required
def update_me():
    d = request.get_json(silent=True) or {}
    if "shop_mode" in d:
        db().execute("UPDATE users SET shop_mode=? WHERE id=?", (1 if d["shop_mode"] else 0, uid()))
    if "savings_goal" in d:
        try:
            goal = float(d["savings_goal"] or 0)
        except (TypeError, ValueError):
            return jsonify(error="Enter a valid goal."), 400
        if not 0 <= goal < 1e12:
            return jsonify(error="Enter a valid goal."), 400
        db().execute("UPDATE users SET savings_goal=? WHERE id=?", (goal, uid()))
    db().commit()
    return "", 204


@app.post("/api/password")
@login_required
def change_password():
    d = request.get_json(silent=True) or {}
    old, new = str(d.get("old", "")), str(d.get("new", ""))
    u = db().execute("SELECT password_hash FROM users WHERE id=?", (uid(),)).fetchone()
    if not check_password_hash(u["password_hash"], old):
        return jsonify(error="Current password is wrong."), 400
    if len(new) < 6:
        return jsonify(error="New password needs 6+ characters."), 400
    db().execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), uid()))
    db().commit()
    return jsonify(ok=True)


# ---------- categories ----------
def cat_name(v):
    return str(v or "").strip()[:30]


@app.post("/api/categories")
@login_required
def add_category():
    name = cat_name((request.get_json(silent=True) or {}).get("name"))
    cats = user_categories()
    if not name:
        return jsonify(error="Enter a category name."), 400
    if name.lower() in [c.lower() for c in cats]:
        return jsonify(error="That category already exists."), 409
    db().execute("INSERT INTO categories(user_id, name) VALUES(?,?)", (uid(), name))
    db().commit()
    return jsonify(ok=True), 201


@app.put("/api/categories")
@login_required
def rename_category():
    d = request.get_json(silent=True) or {}
    old, new = cat_name(d.get("old")), cat_name(d.get("new"))
    cats = user_categories()
    if old not in cats or not new:
        return jsonify(error="Enter a new name."), 400
    if new.lower() in [c.lower() for c in cats if c != old]:
        return jsonify(error="That category already exists."), 409
    for table in ("categories", "expenses", "recurring"):
        col = "name" if table == "categories" else "category"
        db().execute(f"UPDATE {table} SET {col}=? WHERE user_id=? AND {col}=?", (new, uid(), old))
    db().commit()
    return jsonify(ok=True)


@app.delete("/api/categories")
@login_required
def delete_category():
    name = cat_name((request.get_json(silent=True) or {}).get("name"))
    cats = user_categories()
    if name not in cats:
        return jsonify(error="Unknown category."), 400
    if len(cats) == 1:
        return jsonify(error="Keep at least one category."), 400
    used = sum(db().execute(f"SELECT COUNT(*) FROM {t} WHERE user_id=? AND category=?", (uid(), name)).fetchone()[0]
               for t in ("expenses", "recurring"))
    if used:
        return jsonify(error=f"{used} expenses or recurring entries use it. Rename it instead."), 409
    db().execute("DELETE FROM categories WHERE user_id=? AND name=?", (uid(), name))
    db().commit()
    return jsonify(ok=True)


# ---------- expenses ----------
def expense_fields(d):
    desc = str(d.get("description", "")).strip()[:80]
    amount, on, cat = parse_amount(d.get("amount")), clean_date(d.get("spent_on")), d.get("category")
    if not desc or amount is None or on is None or cat not in user_categories():
        return None
    return desc, amount, cat, on


@app.get("/api/expenses")
@login_required
def list_expenses():
    apply_recurring(db(), uid())
    a = request.args
    where, args = ["user_id=?"], [uid()]
    if a.get("month"):
        if not re.fullmatch(r"\d{4}-\d{2}", a["month"]):
            return jsonify(error="Month must look like 2026-11."), 400
        where.append("substr(spent_on,1,7)=?")
        args.append(a["month"])
    if a.get("category") in user_categories():
        where.append("category=?")
        args.append(a["category"])
    if a.get("q"):
        like = a["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("description LIKE ? ESCAPE '\\'")
        args.append(f"%{like}%")
    for key, col, op in (("start", "spent_on", ">="), ("end", "spent_on", "<="), ("min", "amount", ">="), ("max", "amount", "<=")):
        if not a.get(key):
            continue
        try:
            v = float(a[key]) if col == "amount" else date.fromisoformat(a[key]).isoformat()
        except ValueError:
            return jsonify(error="Check your filter values."), 400
        where.append(f"{col}{op}?")
        args.append(v)
    rows = db().execute("SELECT * FROM expenses WHERE " + " AND ".join(where) + " ORDER BY spent_on DESC, id DESC LIMIT 500", args)
    return jsonify([dict(r) for r in rows])


@app.post("/api/expenses")
@login_required
def add_expense():
    f = expense_fields(request.get_json(silent=True) or {})
    if not f:
        return jsonify(error="Add a description, an amount above 0, a category and a valid date."), 400
    cur = db().execute("INSERT INTO expenses(user_id, description, amount, category, spent_on) VALUES(?,?,?,?,?)", (uid(), *f))
    db().commit()
    return jsonify(id=cur.lastrowid), 201


@app.put("/api/expenses/<int:eid>")
@login_required
def edit_expense(eid):
    f = expense_fields(request.get_json(silent=True) or {})
    if not f:
        return jsonify(error="Add a description, an amount above 0, a category and a valid date."), 400
    db().execute("UPDATE expenses SET description=?, amount=?, category=?, spent_on=? WHERE id=? AND user_id=?", (*f, eid, uid()))
    db().commit()
    return jsonify(ok=True)


@app.delete("/api/expenses/<int:eid>")
@login_required
def delete_expense(eid):
    db().execute("DELETE FROM expenses WHERE id=? AND user_id=?", (eid, uid()))
    db().commit()
    return "", 204


def safe(v):  # stop spreadsheet formula injection in exports
    s = str(v)
    return "'" + s if s[:1] in "=+-@" else s


@app.get("/api/export.csv")
@login_required
def export_csv():
    m = month_arg()
    if not m:
        return jsonify(error="Month must look like 2026-11."), 400
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["date", "description", "category", "amount", "source"])
    for r in db().execute("SELECT * FROM expenses WHERE user_id=? AND substr(spent_on,1,7)=? ORDER BY spent_on", (uid(), m)):
        w.writerow([r["spent_on"], safe(r["description"]), r["category"], r["amount"], r["source"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=expenses-{m}.csv"})


# ---------- budgets, savings, summary ----------
@app.put("/api/budgets")
@login_required
def set_budget():
    d = request.get_json(silent=True) or {}
    cat = d.get("category")
    if cat != "ALL":  # one overall monthly budget only
        return jsonify(error="Unknown category."), 400
    try:
        lim = float(d.get("limit") or 0)
    except (TypeError, ValueError):
        return jsonify(error="Enter a valid limit."), 400
    if not 0 <= lim < 1e12:
        return jsonify(error="Enter a valid limit."), 400
    if lim == 0:
        db().execute("DELETE FROM budgets WHERE user_id=? AND category=?", (uid(), cat))
    else:
        db().execute("INSERT OR REPLACE INTO budgets VALUES(?,?,?)", (uid(), cat, lim))
    db().commit()
    return "", 204


@app.get("/api/savings")
@login_required
def list_savings():
    rows = db().execute("SELECT * FROM savings WHERE user_id=? ORDER BY saved_on DESC, id DESC", (uid(),))
    return jsonify([dict(r) for r in rows])


@app.post("/api/savings")
@login_required
def add_saving():
    d = request.get_json(silent=True) or {}
    amount, on = parse_amount(d.get("amount")), clean_date(d.get("saved_on"))
    if amount is None or on is None:
        return jsonify(error="Enter an amount above 0 and a valid date."), 400
    db().execute("INSERT INTO savings(user_id, amount, saved_on, note) VALUES(?,?,?,?)",
                 (uid(), amount, on, str(d.get("note", "")).strip()[:80]))
    db().commit()
    return jsonify(ok=True), 201


@app.delete("/api/savings/<int:sid>")
@login_required
def delete_saving(sid):
    db().execute("DELETE FROM savings WHERE id=? AND user_id=?", (sid, uid()))
    db().commit()
    return "", 204


@app.get("/api/summary")
@login_required
def summary():
    m = month_arg()
    if not m:
        return jsonify(error="Month must look like 2026-11."), 400
    apply_recurring(db(), uid())
    q = db().execute
    cats = {r["category"]: r for r in q(
        "SELECT category, COUNT(*) n, SUM(amount) total FROM expenses WHERE user_id=? AND substr(spent_on,1,7)=? GROUP BY category",
        (uid(), m))}
    limits = {r["category"]: r["limit_amount"] for r in q("SELECT category, limit_amount FROM budgets WHERE user_id=?", (uid(),))}
    rows = [{"category": c, "count": cats[c]["n"] if c in cats else 0, "total": cats[c]["total"] if c in cats else 0,
             "limit": limits.get(c, 0)} for c in user_categories()]
    y, mo = int(m[:4]), int(m[5:])
    months = [f"{t // 12:04d}-{t % 12 + 1:02d}" for t in (y * 12 + mo - 1 - i for i in range(5, -1, -1))]
    spent_by = {r[0]: r[1] for r in q("SELECT substr(spent_on,1,7), SUM(amount) FROM expenses WHERE user_id=? GROUP BY 1", (uid(),))}
    saved_by = {r[0]: r[1] for r in q("SELECT substr(saved_on,1,7), SUM(amount) FROM savings WHERE user_id=? GROUP BY 1", (uid(),))}
    saved_total = q("SELECT COALESCE(SUM(amount),0) FROM savings WHERE user_id=?", (uid(),)).fetchone()[0]
    income_by = {r[0]: r[1] for r in q("SELECT substr(received_on,1,7), SUM(amount) FROM income WHERE user_id=? GROUP BY 1", (uid(),))}
    spent = sum(r["total"] for r in rows)
    now = date.today()
    dim = calendar.monthrange(y, mo)[1]
    is_now, is_past = (y, mo) == (now.year, now.month), (y, mo) < (now.year, now.month)
    elapsed = now.day if is_now else dim if is_past else 0
    top = max(rows, key=lambda r: r["total"])
    insights = {"daily_avg": spent / elapsed if elapsed else 0,
                "projected": spent / elapsed * dim if is_now else None,
                "top_category": top["category"] if top["total"] > 0 else None, "top_total": top["total"],
                "prev_spent": spent_by.get(months[-2], 0)}
    return jsonify(spent=spent, insights=insights, categories=rows, income_month=income_by.get(m, 0), overall_limit=limits.get("ALL", 0),
                   trend=[{"month": x, "spent": spent_by.get(x, 0), "saved": saved_by.get(x, 0), "income": income_by.get(x, 0)} for x in months],
                   saved_total=saved_total, saved_month=saved_by.get(m, 0), count=sum(r["count"] for r in rows),
                   savings_by_month=[{"month": k, "saved": v} for k, v in sorted(saved_by.items(), reverse=True)])


# ---------- income ----------
@app.get("/api/income")
@login_required
def list_income():
    m = request.args.get("month", "")
    sql, args = "SELECT * FROM income WHERE user_id=?", [uid()]
    if re.fullmatch(r"\d{4}-\d{2}", m):
        sql += " AND substr(received_on,1,7)=?"
        args.append(m)
    rows = db().execute(sql + " ORDER BY received_on DESC, id DESC LIMIT 200", args)
    return jsonify([dict(r) for r in rows])


@app.post("/api/income")
@login_required
def add_income():
    d = request.get_json(silent=True) or {}
    amount, on = parse_amount(d.get("amount")), clean_date(d.get("received_on"))
    if amount is None or on is None:
        return jsonify(error="Enter an amount above 0 and a valid date."), 400
    db().execute("INSERT INTO income(user_id, amount, received_on, source) VALUES(?,?,?,?)",
                 (uid(), amount, on, str(d.get("source", "")).strip()[:80]))
    db().commit()
    return jsonify(ok=True), 201


@app.delete("/api/income/<int:iid>")
@login_required
def delete_income(iid):
    db().execute("DELETE FROM income WHERE id=? AND user_id=?", (iid, uid()))
    db().commit()
    return "", 204


# ---------- recurring expenses ----------
@app.get("/api/recurring")
@login_required
def list_recurring():
    rows = db().execute("SELECT * FROM recurring WHERE user_id=? ORDER BY day, id", (uid(),))
    return jsonify([dict(r) for r in rows])


@app.post("/api/recurring")
@login_required
def add_recurring():
    d = request.get_json(silent=True) or {}
    desc, amount, cat = str(d.get("description", "")).strip()[:80], parse_amount(d.get("amount")), d.get("category")
    start = str(d.get("start_month", ""))
    try:
        day = int(d.get("day"))
    except (TypeError, ValueError):
        day = 0
    if not desc or amount is None or cat not in user_categories() or not 1 <= day <= 31 or not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", start):
        return jsonify(error="Add a description, an amount above 0, a category, a day from 1 to 31 and a start month."), 400
    today = date.today()
    gap = (today.year * 12 + today.month) - (int(start[:4]) * 12 + int(start[5:]))
    if not -36 <= gap <= 24:
        return jsonify(error="Start month must be within the last 2 years or the next 3 years."), 400
    db().execute("INSERT INTO recurring(user_id, description, amount, category, day, next_month) VALUES(?,?,?,?,?,?)",
                 (uid(), desc, amount, cat, day, start))
    db().commit()
    apply_recurring(db(), uid())
    return jsonify(ok=True), 201


@app.delete("/api/recurring/<int:rid>")
@login_required
def delete_recurring(rid):
    db().execute("DELETE FROM recurring WHERE id=? AND user_id=?", (rid, uid()))
    db().commit()
    return "", 204


if __name__ == "__main__":
    init_db()
    app.run(debug=True)