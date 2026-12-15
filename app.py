import hmac
import os
import smtplib
import uuid
from email.message import EmailMessage
from datetime import datetime

import mysql.connector
from dotenv import load_dotenv
from flask import (Flask, flash, redirect, render_template, request,
                   send_file, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()
TEACHER_CODE = os.getenv("TEACHER_CODE")

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Add it to your .env file.")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
serializer = URLSafeTimedSerializer(app.secret_key)


@app.errorhandler(CSRFError)
def csrf_error(e):
    flash("Your session expired. Please try again.", "error")
    return redirect(url_for("login"))


@app.errorhandler(429)
def too_many_requests(e):
    flash("Too many attempts. Please wait a minute and try again.", "error")
    return redirect(url_for("login"))


@app.errorhandler(413)
def file_too_large(e):
    flash("That file is too large. The limit is 10 MB.", "error")
    return redirect(url_for("resources"))


# ---------- Upload validation ----------
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx",
                      "txt", "png", "jpg", "jpeg"}
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP = b"PK\x03\x04"
FILE_SIGNATURES = {
    "pdf": [b"%PDF-"],
    "docx": [ZIP], "pptx": [ZIP], "xlsx": [ZIP],
    "doc": [OLE], "ppt": [OLE], "xls": [OLE],
    "png": [b"\x89PNG\r\n\x1a\n"],
    "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"],
}


def validate_upload(file):
    """Return an error message, or None if the file is acceptable."""
    name = file.filename or ""
    if "." not in name:
        return "The file needs an extension, like .pdf or .docx."
    ext = name.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return "This file type is not allowed. Use PDF, Word, PowerPoint, Excel, text or image files."
    head = file.stream.read(2048)
    file.stream.seek(0)
    if ext == "txt":
        if b"\x00" in head:
            return "This does not look like a real text file."
    elif not any(head.startswith(sig) for sig in FILE_SIGNATURES[ext]):
        return "The file content does not match its type."
    return None


def save_upload(file):
    """Save a validated file in the private uploads folder."""
    os.makedirs("uploads", exist_ok=True)
    original = secure_filename(file.filename)
    path = os.path.join("uploads", f"{uuid.uuid4().hex}_{original}")
    file.save(path)
    return original, path


# ---------- Database ----------
db = mysql.connector.connect(
    host=os.getenv("DB_HOST"),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
    database=os.getenv("DB_NAME"),
    autocommit=True
)


@app.before_request
def keep_db_alive():
    db.ping(reconnect=True, attempts=3, delay=1)


# ---------- Home, login, register ----------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["user_id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            session["show_welcome"] = True
            return redirect(url_for("dashboard"))

        flash("Incorrect email or password. Please try again.", "error")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = generate_password_hash(request.form["password"])
        department = request.form["department"]
        semester = request.form.get("semester") or None
        role = request.form["role"]

        if role not in ("student", "teacher"):
            role = "student"

        if role == "teacher":
            semester = None
            code = request.form.get("teacher_code", "")
            if not TEACHER_CODE or not hmac.compare_digest(code.encode(), TEACHER_CODE.encode()):
                flash("Invalid teacher code. Please ask your administrator.", "error")
                return redirect(url_for("register"))
        elif not semester:
            flash("Please select your semester.", "error")
            return redirect(url_for("register"))

        cursor = db.cursor()
        cursor.execute("SELECT user_id FROM users WHERE email = %s", (email,))
        if cursor.fetchone():
            cursor.close()
            flash("An account with this email already exists. Please log in.", "error")
            return redirect(url_for("register"))

        cursor.execute(
            """
            INSERT INTO users (full_name, email, password, role, department, semester)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (name, email, password, role, department, semester)
        )
        db.commit()
        cursor.close()

        flash("Account created. You can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- Dashboard ----------
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT COUNT(*) AS n FROM resources")
    resource_count = cursor.fetchone()["n"]
    cursor.execute("SELECT COUNT(*) AS n FROM question_papers")
    paper_count = cursor.fetchone()["n"]
    cursor.execute("SELECT COUNT(*) AS n FROM users")
    user_count = cursor.fetchone()["n"]
    cursor.execute("""
        SELECT resource_id AS item_id, title, subject, uploaded_at, 'resource' AS kind
        FROM resources
        UNION ALL
        SELECT paper_id, title, subject, uploaded_at, 'paper'
        FROM question_papers
        ORDER BY uploaded_at DESC
        LIMIT 5
    """)
    recent = cursor.fetchall()
    cursor.close()

    return render_template(
        "dashboard.html",
        resource_count=resource_count,
        paper_count=paper_count,
        user_count=user_count,
        recent=recent
    )


@app.route("/dismiss-welcome", methods=["POST"])
def dismiss_welcome():
    session.pop("show_welcome", None)
    return "", 204


# ---------- Study resources ----------
@app.route("/resources")
def resources():
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("""
        SELECT r.resource_id, r.title, r.subject, r.semester, r.resource_type,
               r.file_name, r.file_path, u.full_name AS uploaded_by, r.uploaded_at
        FROM resources r
        LEFT JOIN users u ON r.uploaded_by = u.user_id
        ORDER BY r.uploaded_at DESC
    """)
    resource_rows = cursor.fetchall()

    cursor.execute("""
        SELECT q.paper_id, q.title, q.department, q.subject, q.semester,
               q.exam_type, q.exam_year, q.file_name, q.file_path,
               u.full_name AS uploaded_by, q.uploaded_at
        FROM question_papers q
        LEFT JOIN users u ON q.uploaded_by = u.user_id
        ORDER BY q.exam_year DESC, q.uploaded_at DESC
    """)
    question_papers = cursor.fetchall()
    cursor.close()

    return render_template("resources.html", resources=resource_rows,
                           question_papers=question_papers)


@app.route("/upload-resource", methods=["POST"])
@limiter.limit("20 per hour")
def upload_resource():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if not request.form.get("agree"):
        flash("Please confirm the upload rules.", "error")
        return redirect(url_for("resources"))

    title = request.form["title"].strip()
    subject = request.form["subject"].strip()
    semester = request.form["semester"]
    resource_type = request.form["resource_type"]

    file = request.files.get("file")
    error = "Please select a file." if not file or file.filename == "" else validate_upload(file)
    if error:
        flash(error, "error")
        return redirect(url_for("resources"))

    original, path = save_upload(file)

    cursor = db.cursor()
    cursor.execute(
        """
        INSERT INTO resources
        (title, subject, semester, resource_type, file_name, file_path, uploaded_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (title, subject, semester, resource_type, original, path, session["user_id"])
    )
    db.commit()
    cursor.close()

    flash("Resource uploaded. Thank you for sharing!", "success")
    return redirect(url_for("resources"))


@app.route("/download-resource/<int:resource_id>")
def download_resource(resource_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT file_path, file_name FROM resources WHERE resource_id = %s",
                   (resource_id,))
    row = cursor.fetchone()
    cursor.close()

    if not row or not row["file_path"] or not os.path.exists(row["file_path"]):
        flash("This file is not available.", "error")
        return redirect(url_for("resources"))

    return send_file(row["file_path"], as_attachment=True, download_name=row["file_name"])


@app.route("/upload-question-paper", methods=["POST"])
@limiter.limit("20 per hour")
def upload_question_paper():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if not request.form.get("agree"):
        flash("Please confirm the upload rules.", "error")
        return redirect(url_for("resources"))

    title = request.form["title"].strip()
    department = request.form["department"].strip()
    subject = request.form["subject"].strip()
    semester = request.form["semester"]
    exam_type = request.form["exam_type"]
    exam_year = request.form["exam_year"]

    file = request.files.get("file")
    error = "Please select a file." if not file or file.filename == "" else validate_upload(file)
    if error:
        flash(error, "error")
        return redirect(url_for("resources"))

    original, path = save_upload(file)

    cursor = db.cursor()
    cursor.execute(
        """
        INSERT INTO question_papers
        (title, department, subject, semester, exam_type, exam_year,
         file_name, file_path, uploaded_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (title, department, subject, semester, exam_type, exam_year,
         original, path, session["user_id"])
    )
    db.commit()
    cursor.close()

    flash("Question paper uploaded. Thank you for sharing!", "success")
    return redirect(url_for("resources"))


@app.route("/download-question-paper/<int:paper_id>")
def download_question_paper(paper_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT file_path, file_name FROM question_papers WHERE paper_id = %s",
                   (paper_id,))
    row = cursor.fetchone()
    cursor.close()

    if not row or not row["file_path"] or not os.path.exists(row["file_path"]):
        flash("This file is not available.", "error")
        return redirect(url_for("resources"))

    return send_file(row["file_path"], as_attachment=True, download_name=row["file_name"])


# ---------- Lost and Found with smart matching ----------
LF_CATEGORIES = ["Electronics", "Documents", "Books", "Clothing", "Accessories", "Other"]


def item_text(i):
    return f'{i["title"]} {i["title"]} {i["category"]} {i["location"]} {i["description"]}'


def find_matches(items, user_id, limit=3, threshold=0.25):
    mine = [i for i in items if i["reported_by"] == user_id]
    if not mine or len(items) < 2:
        return {}

    try:
        vectorizer = TfidfVectorizer(stop_words="english")
        matrix = vectorizer.fit_transform([item_text(i) for i in items])
    except ValueError:
        return {}

    position = {i["item_id"]: n for n, i in enumerate(items)}
    result = {}

    for m in mine:
        sims = cosine_similarity(matrix[position[m["item_id"]]], matrix)[0]
        scored = []
        for n, other in enumerate(items):
            if other["item_type"] == m["item_type"] or other["reported_by"] == user_id:
                continue
            score = sims[n] + (0.15 if other["category"] == m["category"] else 0)
            if score >= threshold:
                scored.append((round(min(score, 1) * 100), other))
        scored.sort(key=lambda s: s[0], reverse=True)
        if scored:
            result[m["item_id"]] = scored[:limit]

    return result


@app.route("/lostandfound")
def lostandfound():
    if "user_id" not in session:
        return redirect(url_for("login"))

    q = request.args.get("q", "").strip()
    item_type = request.args.get("type", "")
    category = request.args.get("category", "")

    sql = """
        SELECT i.item_id, i.item_type, i.title, i.category, i.description,
               i.location, i.event_date, i.status, i.reported_by,
               u.full_name AS reporter
        FROM lost_found_items i
        JOIN users u ON i.reported_by = u.user_id
        WHERE i.status = 'open'
    """
    params = []
    if q:
        sql += " AND (i.title LIKE %s OR i.description LIKE %s)"
        params += [f"%{q}%", f"%{q}%"]
    if item_type in ("lost", "found"):
        sql += " AND i.item_type = %s"
        params.append(item_type)
    if category in LF_CATEGORIES:
        sql += " AND i.category = %s"
        params.append(category)
    sql += " ORDER BY i.created_at DESC"

    cursor = db.cursor(dictionary=True)
    cursor.execute(sql, params)
    items = cursor.fetchall()

    cursor.execute("""
        SELECT item_id, item_type, title, category, description, location,
               event_date, reported_by, verify_question
        FROM lost_found_items
        WHERE status = 'open'
    """)
    open_items = cursor.fetchall()
    cursor.close()

    user_id = session["user_id"]
    matches = find_matches(open_items, user_id)
    my_items = [i for i in open_items if i["reported_by"] == user_id]

    return render_template(
        "lostandfound.html",
        items=items, categories=LF_CATEGORIES, q=q,
        item_type=item_type, category=category,
        matches=matches, my_items=my_items
    )


@app.route("/lostandfound/report", methods=["POST"])
def report_item():
    if "user_id" not in session:
        return redirect(url_for("login"))

    item_type = request.form["item_type"]
    title = request.form["title"].strip()
    category = request.form["category"]
    description = request.form["description"].strip()
    location = request.form["location"].strip()
    event_date = request.form["event_date"]
    verify_question = request.form.get("verify_question", "").strip() or None
    verify_answer = request.form.get("verify_answer", "").strip().lower() or None

    if (item_type not in ("lost", "found") or category not in LF_CATEGORIES
            or not title or not description or not location or not event_date):
        flash("Please fill in all the required fields.", "error")
        return redirect(url_for("lostandfound"))

    cursor = db.cursor()
    cursor.execute(
        """
        INSERT INTO lost_found_items
        (item_type, title, category, description, location, event_date,
         verify_question, verify_answer, reported_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (item_type, title, category, description, location, event_date,
         verify_question, verify_answer, session["user_id"])
    )
    db.commit()
    cursor.close()

    flash("Your report has been added.", "success")
    return redirect(url_for("lostandfound"))


@app.route("/lostandfound/<int:item_id>/resolve", methods=["POST"])
def resolve_item(item_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor()
    cursor.execute(
        "UPDATE lost_found_items SET status = 'returned' "
        "WHERE item_id = %s AND reported_by = %s",
        (item_id, session["user_id"])
    )
    db.commit()
    changed = cursor.rowcount
    cursor.close()

    flash("Marked as returned. Thank you!" if changed else "You can only close your own reports.",
          "success" if changed else "error")
    return redirect(url_for("lostandfound"))


@app.route("/lostandfound/<int:item_id>/claim", methods=["POST"])
@limiter.limit("5 per minute")
def claim_item(item_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    answer = request.form.get("answer", "").strip().lower()

    cursor = db.cursor(dictionary=True)
    cursor.execute(
        """
        SELECT i.verify_answer, i.reported_by, i.title, u.full_name, u.email
        FROM lost_found_items i
        JOIN users u ON i.reported_by = u.user_id
        WHERE i.item_id = %s AND i.item_type = 'found' AND i.status = 'open'
        """,
        (item_id,)
    )
    item = cursor.fetchone()

    if not item or item["reported_by"] == session["user_id"]:
        cursor.close()
        flash("This item is not available to claim.", "error")
        return redirect(url_for("lostandfound"))

    if item["verify_answer"] and answer != item["verify_answer"]:
        cursor.close()
        flash("That answer does not match. Please try again.", "error")
        return redirect(url_for("lostandfound"))

    cursor.execute("UPDATE lost_found_items SET status = 'claimed' WHERE item_id = %s",
                   (item_id,))
    db.commit()
    cursor.close()

    flash(
        f"Verified! Contact {item['full_name']} at {item['email']} "
        f"to collect your {item['title']}. Save these details now.",
        "success"
    )
    return redirect(url_for("lostandfound"))


# ---------- Forgot and reset password ----------
def send_reset_email(to_email, link):
    host = os.getenv("MAIL_HOST")
    user = os.getenv("MAIL_USER")
    password = os.getenv("MAIL_PASSWORD")

    if not (host and user and password):
        print("\n[DEV] Password reset link:", link, "\n")
        return

    msg = EmailMessage()
    msg["Subject"] = "Reset your CampusConnect password"
    msg["From"] = user
    msg["To"] = to_email
    msg.set_content(
        "Open this link to reset your password (valid for 30 minutes):\n\n"
        f"{link}\n\nIf you did not ask for this, ignore this email."
    )
    with smtplib.SMTP_SSL(host, 465) as server:
        server.login(user, password)
        server.send_message(msg)


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"].strip().lower()

        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT user_id, password FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            token = serializer.dumps(
                {"uid": user["user_id"], "pw": user["password"][-10:]},
                salt="password-reset"
            )
            link = url_for("reset_password", token=token, _external=True)
            send_reset_email(email, link)

        flash("If that email is registered, a reset link has been sent.", "success")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        data = serializer.loads(token, salt="password-reset", max_age=1800)
    except (SignatureExpired, BadSignature):
        flash("This reset link is invalid or has expired.", "error")
        return redirect(url_for("forgot_password"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT user_id, password FROM users WHERE user_id = %s", (data["uid"],))
    user = cursor.fetchone()
    cursor.close()

    if not user or user["password"][-10:] != data["pw"]:
        flash("This reset link was already used or is invalid.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        new_password = request.form["password"]
        if len(new_password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return redirect(url_for("reset_password", token=token))

        cursor = db.cursor()
        cursor.execute("UPDATE users SET password = %s WHERE user_id = %s",
                       (generate_password_hash(new_password), user["user_id"]))
        db.commit()
        cursor.close()

        flash("Password updated. You can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")


# ---------- SkillSwap ----------
SS_CATEGORIES = ["Programming", "Design", "Communication", "Academic", "Other"]
SS_LEVELS = ["Beginner", "Intermediate", "Advanced"]


@app.route("/skillswap")
def skillswap():
    if "user_id" not in session:
        return redirect(url_for("login"))

    uid = session["user_id"]
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "")
    level = request.args.get("level", "")

    sql = """
        SELECT s.skill_id, s.skill_name, s.category, s.level, s.description,
               s.owner_id, u.full_name AS owner,
               (SELECT ROUND(AVG(r.rating), 1) FROM skill_requests r
                WHERE r.skill_id = s.skill_id AND r.rating IS NOT NULL) AS avg_rating,
               (SELECT COUNT(r.rating) FROM skill_requests r
                WHERE r.skill_id = s.skill_id AND r.rating IS NOT NULL) AS rating_count
        FROM skills s
        JOIN users u ON s.owner_id = u.user_id
        WHERE 1 = 1
    """
    params = []
    if q:
        sql += " AND (s.skill_name LIKE %s OR s.description LIKE %s)"
        params += [f"%{q}%", f"%{q}%"]
    if category in SS_CATEGORIES:
        sql += " AND s.category = %s"
        params.append(category)
    if level in SS_LEVELS:
        sql += " AND s.level = %s"
        params.append(level)
    sql += " ORDER BY s.created_at DESC"

    cursor = db.cursor(dictionary=True)
    cursor.execute(sql, params)
    skills = cursor.fetchall()

    cursor.execute("SELECT skill_id, status FROM skill_requests WHERE requester_id = %s", (uid,))
    requested = {r["skill_id"]: r["status"] for r in cursor.fetchall()}

    cursor.execute(
        """
        SELECT r.request_id, r.status, r.delivery, r.session_time, r.meet_link,
               r.resource_link, r.file_name, r.teacher_note, r.rating, r.feedback,
               s.skill_name, u.full_name AS owner, u.email AS owner_email
        FROM skill_requests r
        JOIN skills s ON r.skill_id = s.skill_id
        JOIN users u ON s.owner_id = u.user_id
        WHERE r.requester_id = %s
        ORDER BY r.created_at DESC
        """,
        (uid,)
    )
    my_requests = cursor.fetchall()

    cursor.execute(
        """
        SELECT r.request_id, s.skill_name, u.full_name AS requester
        FROM skill_requests r
        JOIN skills s ON r.skill_id = s.skill_id
        JOIN users u ON r.requester_id = u.user_id
        WHERE s.owner_id = %s AND r.status = 'pending'
        ORDER BY r.created_at DESC
        """,
        (uid,)
    )
    incoming = cursor.fetchall()

    cursor.execute(
        """
        SELECT s.skill_name, r.rating, r.feedback, u.full_name AS learner
        FROM skill_requests r
        JOIN skills s ON r.skill_id = s.skill_id
        JOIN users u ON r.requester_id = u.user_id
        WHERE s.owner_id = %s AND r.rating IS NOT NULL
        ORDER BY r.created_at DESC
        LIMIT 10
        """,
        (uid,)
    )
    feedback_received = cursor.fetchall()
    cursor.close()

    return render_template(
        "skillswap.html",
        skills=skills, requested=requested, my_requests=my_requests,
        incoming=incoming, feedback_received=feedback_received,
        categories=SS_CATEGORIES, levels=SS_LEVELS,
        q=q, category=category, level=level
    )


@app.route("/skillswap/add", methods=["POST"])
def add_skill():
    if "user_id" not in session:
        return redirect(url_for("login"))

    skill_name = request.form["skill_name"].strip()
    category = request.form["category"]
    level = request.form["level"]
    description = request.form["description"].strip()

    if (not skill_name or not description
            or category not in SS_CATEGORIES or level not in SS_LEVELS):
        flash("Please fill in all the fields.", "error")
        return redirect(url_for("skillswap"))

    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO skills (owner_id, skill_name, category, level, description) "
        "VALUES (%s, %s, %s, %s, %s)",
        (session["user_id"], skill_name, category, level, description)
    )
    db.commit()
    cursor.close()

    flash("Your skill has been added.", "success")
    return redirect(url_for("skillswap"))


@app.route("/skillswap/<int:skill_id>/request", methods=["POST"])
def request_skill(skill_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    uid = session["user_id"]
    cursor = db.cursor(dictionary=True)

    cursor.execute("SELECT owner_id FROM skills WHERE skill_id = %s", (skill_id,))
    skill = cursor.fetchone()
    if not skill or skill["owner_id"] == uid:
        cursor.close()
        flash("You cannot request this skill.", "error")
        return redirect(url_for("skillswap"))

    cursor.execute(
        "SELECT request_id FROM skill_requests WHERE skill_id = %s AND requester_id = %s",
        (skill_id, uid)
    )
    if cursor.fetchone():
        cursor.close()
        flash("You have already requested this skill.", "error")
        return redirect(url_for("skillswap"))

    cursor.execute("INSERT INTO skill_requests (skill_id, requester_id) VALUES (%s, %s)",
                   (skill_id, uid))
    db.commit()
    cursor.close()

    flash("Request sent.", "success")
    return redirect(url_for("skillswap"))


@app.route("/skillswap/request/<int:request_id>/respond", methods=["POST"])
def respond_request(request_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    action = request.form.get("action")
    uid = session["user_id"]

    if action == "decline":
        cursor = db.cursor()
        cursor.execute(
            """
            UPDATE skill_requests r JOIN skills s ON r.skill_id = s.skill_id
            SET r.status = 'declined'
            WHERE r.request_id = %s AND s.owner_id = %s AND r.status = 'pending'
            """,
            (request_id, uid)
        )
        db.commit()
        changed = cursor.rowcount
        cursor.close()
        flash("Request declined." if changed else "This request is not available.",
              "success" if changed else "error")
        return redirect(url_for("skillswap"))

    if action != "accept":
        flash("Invalid action.", "error")
        return redirect(url_for("skillswap"))

    delivery = request.form.get("delivery")
    note = request.form.get("teacher_note", "").strip()[:500] or None
    session_time = meet_link = resource_link = file_name = file_path = None

    if delivery == "live":
        meet_link = request.form.get("meet_link", "").strip()
        raw_time = request.form.get("session_time", "").strip()
        if not meet_link.startswith("https://meet.google.com/") or not raw_time:
            flash("Please add a date, a time and a Google Meet link.", "error")
            return redirect(url_for("skillswap"))
        session_time = raw_time.replace("T", " ")
    elif delivery == "notes":
        resource_link = request.form.get("resource_link", "").strip() or None
        if resource_link and not resource_link.startswith("https://"):
            flash("The notes link must start with https://", "error")
            return redirect(url_for("skillswap"))
        file = request.files.get("file")
        if file and file.filename:
            error = validate_upload(file)
            if error:
                flash(error, "error")
                return redirect(url_for("skillswap"))
            file_name, file_path = save_upload(file)
        if not (resource_link or file_path or note):
            flash("Add a link, a file or a message for the learner.", "error")
            return redirect(url_for("skillswap"))
    else:
        flash("Please choose how you will teach.", "error")
        return redirect(url_for("skillswap"))

    cursor = db.cursor()
    cursor.execute(
        """
        UPDATE skill_requests r JOIN skills s ON r.skill_id = s.skill_id
        SET r.status = 'accepted', r.delivery = %s, r.session_time = %s,
            r.meet_link = %s, r.resource_link = %s, r.file_name = %s,
            r.file_path = %s, r.teacher_note = %s
        WHERE r.request_id = %s AND s.owner_id = %s AND r.status = 'pending'
        """,
        (delivery, session_time, meet_link, resource_link, file_name,
         file_path, note, request_id, uid)
    )
    db.commit()
    changed = cursor.rowcount
    cursor.close()

    flash("Request accepted." if changed else "This request is not available.",
          "success" if changed else "error")
    return redirect(url_for("skillswap"))


@app.route("/skillswap/request/<int:request_id>/resource")
def skill_resource(request_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute(
        """
        SELECT r.file_path, r.file_name, r.requester_id, s.owner_id
        FROM skill_requests r JOIN skills s ON r.skill_id = s.skill_id
        WHERE r.request_id = %s AND r.status IN ('accepted', 'completed')
        """,
        (request_id,)
    )
    row = cursor.fetchone()
    cursor.close()

    uid = session["user_id"]
    if (not row or uid not in (row["requester_id"], row["owner_id"])
            or not row["file_path"] or not os.path.exists(row["file_path"])):
        flash("This file is not available.", "error")
        return redirect(url_for("skillswap"))

    return send_file(row["file_path"], as_attachment=True, download_name=row["file_name"])


@app.route("/skillswap/request/<int:request_id>/rate", methods=["POST"])
def rate_request(request_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    try:
        rating = int(request.form.get("rating", "0"))
    except ValueError:
        rating = 0
    feedback = request.form.get("feedback", "").strip()[:500] or None

    if rating < 1 or rating > 5:
        flash("Please choose a rating from 1 to 5.", "error")
        return redirect(url_for("skillswap"))

    cursor = db.cursor()
    cursor.execute(
        """
        UPDATE skill_requests
        SET status = 'completed', rating = %s, feedback = %s
        WHERE request_id = %s AND requester_id = %s AND status = 'accepted'
        """,
        (rating, feedback, request_id, session["user_id"])
    )
    db.commit()
    changed = cursor.rowcount
    cursor.close()

    flash("Thank you for your feedback!" if changed else "This request is not available.",
          "success" if changed else "error")
    return redirect(url_for("skillswap"))


# ---------- Announcements ----------
AN_DEPARTMENTS = {
    "computer-science": "Computer Science",
    "information-technology": "Information Technology",
    "management": "Management",
}


@app.route("/announcements")
def announcements():
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT department FROM users WHERE user_id = %s", (session["user_id"],))
    me = cursor.fetchone()
    dept = me["department"] if me else None

    cursor.execute(
        """
        SELECT a.announcement_id, a.title, a.body, a.department, a.urgent,
               a.created_at, a.posted_by, u.full_name AS author
        FROM announcements a
        JOIN users u ON a.posted_by = u.user_id
        WHERE a.department IS NULL OR a.department = %s
        ORDER BY a.urgent DESC, a.created_at DESC
        """,
        (dept,)
    )
    items = cursor.fetchall()
    cursor.close()

    return render_template("announcements.html", items=items, departments=AN_DEPARTMENTS)


@app.route("/announcements/post", methods=["POST"])
def post_announcement():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if session.get("role") != "teacher":
        flash("Only teachers can post announcements.", "error")
        return redirect(url_for("announcements"))

    title = request.form["title"].strip()
    body = request.form["body"].strip()
    department = request.form.get("department", "")
    urgent = 1 if request.form.get("urgent") else 0

    if not title or not body or (department and department not in AN_DEPARTMENTS):
        flash("Please add a title and a message.", "error")
        return redirect(url_for("announcements"))

    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO announcements (title, body, department, urgent, posted_by) "
        "VALUES (%s, %s, %s, %s, %s)",
        (title, body, department or None, urgent, session["user_id"])
    )
    db.commit()
    cursor.close()

    flash("Announcement posted.", "success")
    return redirect(url_for("announcements"))


@app.route("/announcements/<int:announcement_id>/delete", methods=["POST"])
def delete_announcement(announcement_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor()
    cursor.execute(
        "DELETE FROM announcements WHERE announcement_id = %s AND posted_by = %s",
        (announcement_id, session["user_id"])
    )
    db.commit()
    changed = cursor.rowcount
    cursor.close()

    flash("Announcement deleted." if changed else "You can only delete your own announcements.",
          "success" if changed else "error")
    return redirect(url_for("announcements"))
# ---------- Teacher Availability ----------
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]


def fmt_time(value):
    """MySQL TIME arrives as a timedelta; show it like 9:30 AM."""
    total = int(value.total_seconds())
    shown = datetime(2000, 1, 1, total // 3600, (total % 3600) // 60)
    return shown.strftime("%I:%M %p").lstrip("0")


@app.route("/teachers")
def teachers():
    if "user_id" not in session:
        return redirect(url_for("login"))

    q = request.args.get("q", "").strip()
    dept = request.args.get("dept", "")
    day = request.args.get("day", "")

    sql = "SELECT user_id, full_name, email, department FROM users WHERE role = 'teacher'"
    params = []
    if q:
        sql += " AND full_name LIKE %s"
        params.append(f"%{q}%")
    if dept in AN_DEPARTMENTS:
        sql += " AND department = %s"
        params.append(dept)
    sql += " ORDER BY full_name"

    cursor = db.cursor(dictionary=True)
    cursor.execute(sql, params)
    people = cursor.fetchall()

    cursor.execute(
        "SELECT slot_id, teacher_id, day_of_week, start_time, end_time, room, note "
        "FROM teacher_availability "
        "ORDER BY FIELD(day_of_week, 'Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'), start_time"
    )
    all_slots = cursor.fetchall()
    cursor.close()

    now = datetime.now()
    today = now.strftime("%A")
    now_secs = now.hour * 3600 + now.minute * 60

    by_teacher = {}
    for s in all_slots:
        if day in DAYS and s["day_of_week"] != day:
            continue
        s["start_label"] = fmt_time(s["start_time"])
        s["end_label"] = fmt_time(s["end_time"])
        s["is_now"] = (
            s["day_of_week"] == today
            and s["start_time"].total_seconds() <= now_secs < s["end_time"].total_seconds()
        )
        by_teacher.setdefault(s["teacher_id"], []).append(s)

    cards = []
    for p in people:
        slots = by_teacher.get(p["user_id"], [])
        if day in DAYS and not slots:
            continue
        p["slots"] = slots
        p["available_now"] = any(s["is_now"] for s in slots)
        cards.append(p)

    return render_template(
        "teachers.html", teachers=cards, departments=AN_DEPARTMENTS, days=DAYS,
        q=q, dept=dept, day=day, today=today
    )


@app.route("/teachers/slot/add", methods=["POST"])
def add_slot():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if session.get("role") != "teacher":
        flash("Only teachers can add availability.", "error")
        return redirect(url_for("teachers"))

    day = request.form.get("day", "")
    room = request.form.get("room", "").strip()[:60]
    note = request.form.get("note", "").strip()[:150]

    try:
        start = datetime.strptime(request.form.get("start_time", ""), "%H:%M")
        end = datetime.strptime(request.form.get("end_time", ""), "%H:%M")
    except ValueError:
        flash("Please choose a valid start and end time.", "error")
        return redirect(url_for("teachers"))

    if day not in DAYS or not room or end <= start:
        flash("Choose a day and room, and make sure the end time is after the start time.", "error")
        return redirect(url_for("teachers"))

    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO teacher_availability (teacher_id, day_of_week, start_time, end_time, room, note) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (session["user_id"], day, start.strftime("%H:%M:00"), end.strftime("%H:%M:00"), room, note or None)
    )
    db.commit()
    cursor.close()

    flash("Availability added.", "success")
    return redirect(url_for("teachers"))


@app.route("/teachers/slot/<int:slot_id>/delete", methods=["POST"])
def delete_slot(slot_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cursor = db.cursor()
    cursor.execute(
        "DELETE FROM teacher_availability WHERE slot_id = %s AND teacher_id = %s",
        (slot_id, session["user_id"])
    )
    db.commit()
    changed = cursor.rowcount
    cursor.close()

    flash("Time slot removed." if changed else "You can only remove your own time slots.",
          "success" if changed else "error")
    return redirect(url_for("teachers"))


if __name__ == "__main__":
    # Set FLASK_DEBUG=1 in .env while developing. Leave it out for the demo.
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
