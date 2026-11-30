
# ==========================================
# CAMPUSFIX - SMART CSE ISSUE REPORTING SYSTEM
# Flask Backend with SQLite Authentication
# ==========================================

import os
import secrets
import sqlite3
import csv
import io

from pathlib import Path
from werkzeug.utils import secure_filename
from flask import Response
from flask import (
    Flask,
    render_template,
    render_template_string,
    request,
    redirect,
    url_for,
    flash,
    abort,
    jsonify,
    current_app
)

from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import get_db, init_app


# ==========================================
# 1. FLASK APPLICATION SETUP
# ==========================================

app = Flask(__name__)

# Create instance folder automatically
instance_folder = Path(app.instance_path)
instance_folder.mkdir(parents=True, exist_ok=True)

# SQLite database location
app.config["DATABASE"] = str(
    instance_folder / "campusfix.db"
)


# ==========================================
# 2. SECRET KEY CONFIGURATION
# ==========================================

# Use environment variable if available
secret_key = os.environ.get("CAMPUSFIX_SECRET_KEY")

# Local development secret key
if not secret_key:

    secret_file = instance_folder / ".dev_secret_key"

    if secret_file.exists():

        secret_key = secret_file.read_text(
            encoding="utf-8"
        ).strip()

    else:

        secret_key = secrets.token_hex(32)

        secret_file.write_text(
            secret_key,
            encoding="utf-8"
        )

app.config["SECRET_KEY"] = secret_key
# ==========================================
# PROFILE PICTURE CONFIGURATION
# ==========================================

PROFILE_UPLOAD_FOLDER = os.path.join(
    app.static_folder,
    "uploads",
    "profiles"
)

os.makedirs(
    PROFILE_UPLOAD_FOLDER,
    exist_ok=True
)

app.config["PROFILE_UPLOAD_FOLDER"] = PROFILE_UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

ALLOWED_PROFILE_EXTENSIONS = {
    "png",
    "jpg",
    "jpeg",
    "webp"
}


def allowed_profile_picture(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_PROFILE_EXTENSIONS
    )

# Cookie security settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# ==========================================
# 3. INITIALIZE DATABASE
# ==========================================

init_app(app)


# ==========================================
# 4. CSRF SECURITY
# ==========================================

csrf = CSRFProtect(app)


# ==========================================
# 5. FLASK LOGIN CONFIGURATION
# ==========================================

login_manager = LoginManager()

login_manager.init_app(app)

login_manager.login_view = "login"

login_manager.login_message = (
    "Please login to access your dashboard."
)


# ==========================================
# 6. USER MODEL
# ==========================================

class User(UserMixin):

    def __init__(
        self,
        user_id,
        full_name,
        email,
        role
    ):

        self.id = str(user_id)

        self.full_name = full_name

        self.email = email

        self.role = role


# ==========================================

    
@login_manager.user_loader
def load_user(user_id):

    db = get_db()

    user = db.execute(
        """
        SELECT id, full_name, email, role, is_active
        FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    if user is None:
        return None

    if user["is_active"] == 0:
        return None

    return User(
        user["id"],
        user["full_name"],
        user["email"],
        user["role"]
    )



# ==========================================
# 8. HOMEPAGE
# ==========================================
@app.route("/")

def home():

    return render_template("index.html")

# ==========================================
# 9. LOGIN & REGISTRATION PAGE
# ==========================================


@app.route("/auth")
def auth():

    if current_user.is_authenticated:

        if current_user.role == "admin":
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("dashboard"))

    return render_template("auth.html")



# ==========================================
# 10. STUDENT REGISTRATION
# ==========================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    # Open Registration form
    if request.method == "GET":

        return redirect(
            url_for("auth", form="register")
        )

    if current_user.is_authenticated:

        return redirect(
            url_for("dashboard")
        )

    # Get registration information
    full_name = request.form.get(
        "full_name", ""
    ).strip()

    student_id = request.form.get(
        "student_id", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip().lower()

    password = request.form.get(
        "password", ""
    )

    confirm_password = request.form.get(
        "confirm_password", ""
    )

    # Check required fields
    if not all([
        full_name,
        student_id,
        email,
        password,
        confirm_password
    ]):

        flash(
            "Please fill in all required fields.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Validate name and student ID length
    if len(full_name) > 150 or len(student_id) > 50:

        flash(
            "Name or Student ID is too long.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Basic email validation
    if len(email) > 254 or "@" not in email:

        flash(
            "Please enter a valid email address.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Password length
    if len(password) < 8:

        flash(
            "Password must contain at least 8 characters.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Password confirmation
    if password != confirm_password:

        flash(
            "Passwords do not match!",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    db = get_db()

    # Check duplicate email or student ID
    existing_user = db.execute(
        """
        SELECT id
        FROM users
        WHERE email = ? OR student_id = ?
        """,
        (email, student_id)
    ).fetchone()

    if existing_user:

        flash(
            "Email or Student ID is already registered.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Secure password hashing
    hashed_password = generate_password_hash(
        password
    )

    # Save student to SQLite database
    try:

        db.execute(
            """
            INSERT INTO users (
                full_name,
                student_id,
                email,
                password_hash,
                role
            )
            VALUES (?, ?, ?, ?, 'student')
            """,
            (
                full_name,
                student_id,
                email,
                hashed_password
            )
        )

        db.commit()

    except sqlite3.IntegrityError:

        db.rollback()

        flash(
            "Email or Student ID is already registered.",
            "error"
        )

        return redirect(
            url_for("auth", form="register")
        )

    # Registration completed
    flash(
        "Registration successful! Please login.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# ==========================================
# 11. LOGIN AUTHENTICATION
# ==========================================


@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    # Display login form
    if request.method == "GET":

        return redirect(
            url_for("auth")
        )

    # Redirect already authenticated users
    if current_user.is_authenticated:

        if current_user.role == "admin":
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("dashboard"))

    # Get login details
    email = request.form.get(
        "email", ""
    ).strip().lower()

    password = request.form.get(
        "password", ""
    )

    remember = (
        request.form.get("remember") == "on"
    )

    # Validate fields
    if not email or not password:

        flash(
            "Email and password are required.",
            "error"
        )

        return redirect(url_for("auth"))

    db = get_db()

    # Find account by email
    user_data = db.execute(
        """
        SELECT *
        FROM users
        WHERE email = ?
        """,
        (email,)
    ).fetchone()

    # Verify password
    valid_login = (
        user_data is not None
        and check_password_hash(
            user_data["password_hash"],
            password
        )
    )


    if not valid_login:

        flash(
            "Invalid email or password.",
            "error"
        )

        return redirect(url_for("auth"))

    # Check account activation status
    if user_data["is_active"] == 0:

        flash(
            "Your account has been deactivated. Please contact the administrator.",
            "error"
        )

        return redirect(url_for("auth"))

    # Create authenticated user
    user = User(
        user_data["id"],
        user_data["full_name"],
        user_data["email"],
        user_data["role"]
    )

    login_user(
        user,
        remember=remember,
        fresh=True
    )

    if user.role == "admin":
        return redirect(url_for("admin_dashboard"))

    return redirect(url_for("dashboard"))

       
    
    
        
   
        



# ==========================================
# 12. TEMPORARY DASHBOARD
# ==========================================


       

# ==========================================
# STUDENT DASHBOARD - LIVE DATABASE
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    # Student access only
    if current_user.role != "student":
        return "Access denied: Student dashboard only.", 403

    db = get_db()
    student_id = int(current_user.id)

    # ======================================
    # 1. ISSUE STATISTICS
    # ======================================

    stats = db.execute(
        """
        SELECT
            COUNT(*) AS total,

            COALESCE(SUM(
                CASE WHEN status = 'Submitted'
                THEN 1 ELSE 0 END
            ), 0) AS submitted,

            COALESCE(SUM(
                CASE WHEN status = 'Under Review'
                THEN 1 ELSE 0 END
            ), 0) AS under_review,

            COALESCE(SUM(
                CASE WHEN status = 'In Progress'
                THEN 1 ELSE 0 END
            ), 0) AS in_progress,

            COALESCE(SUM(
                CASE WHEN status = 'Resolved'
                THEN 1 ELSE 0 END
            ), 0) AS resolved

        FROM issues
        WHERE student_id = ?
        """,
        (student_id,)
    ).fetchone()

    # ======================================
    # 2. ISSUES SUPPORTED THROUGH VOTING
    # ======================================

    supported_result = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM votes
        WHERE voter_id = ?
        """,
        (student_id,)
    ).fetchone()

    issues_supported = supported_result["total"]

    # ======================================
    # 3. RECENT FIVE REPORTS
    # ======================================

    recent_issues = db.execute(
        """
        SELECT
            id,
            title,
            category,
            floor,
            room,
            severity,
            priority_score,
            status,
            created_at

        FROM issues

        WHERE student_id = ?

        ORDER BY created_at DESC, id DESC

        LIMIT 5
        """,
        (student_id,)
    ).fetchall()

    # ======================================
    # 4. UNREAD NOTIFICATIONS
    # ======================================

    unread_count = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM notifications
        WHERE user_id = ?
        AND is_read = 0
        """,
        (student_id,)
    ).fetchone()["total"]

    # ======================================
    # 5. RENDER DASHBOARD
    # ======================================

    return render_template(
        "student/dashboard.html",
        student=current_user,
        stats=stats,
        issues_supported=issues_supported,
        recent_issues=recent_issues,
        unread_count=unread_count
    )
    
# ==========================================
# ADMIN DASHBOARD
# ==========================================


# ==========================================
# ADMIN - DASHBOARD & ANALYTICS
# ==========================================

@app.route("/admin/dashboard")
@login_required
def admin_dashboard():

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    # ==========================================
    # 1. OVERALL ISSUE STATISTICS
    # ==========================================

    stats = db.execute("""
        SELECT
            COUNT(*) AS total,

            COALESCE(SUM(
                CASE WHEN status = 'Submitted'
                THEN 1 ELSE 0 END
            ), 0) AS submitted,

            COALESCE(SUM(
                CASE WHEN status = 'Under Review'
                THEN 1 ELSE 0 END
            ), 0) AS under_review,

            COALESCE(SUM(
                CASE WHEN status = 'In Progress'
                THEN 1 ELSE 0 END
            ), 0) AS in_progress,

            COALESCE(SUM(
                CASE WHEN status = 'Resolved'
                THEN 1 ELSE 0 END
            ), 0) AS resolved,

            COALESCE(SUM(
                CASE WHEN safety_flag = 1
                THEN 1 ELSE 0 END
            ), 0) AS urgent

        FROM issues
    """).fetchone()

    # ==========================================
    # 2. STUDENT STATISTICS
    # ==========================================

    student_stats = db.execute("""
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(
                CASE WHEN is_active = 1
                THEN 1 ELSE 0 END
            ), 0) AS active,
            COALESCE(SUM(
                CASE WHEN is_active = 0
                THEN 1 ELSE 0 END
            ), 0) AS inactive
        FROM users
        WHERE role = 'student'
    """).fetchone()

    total_students = student_stats["total"]

    # ==========================================
    # 3. COMMUNITY VOTES
    # ==========================================

    total_votes = db.execute("""
        SELECT COUNT(*) AS total
        FROM votes
    """).fetchone()["total"]

    # ==========================================
    # 4. LATEST ISSUES
    # ==========================================

    recent_issues = db.execute("""
        SELECT
            i.id,
            i.title,
            i.category,
            i.floor,
            i.room,
            i.severity,
            i.priority_score,
            i.status,
            i.created_at,
            i.safety_flag,
            u.full_name AS student_name

        FROM issues AS i

        JOIN users AS u
        ON i.student_id = u.id

        ORDER BY i.created_at DESC, i.id DESC

        LIMIT 8
    """).fetchall()

    # ==========================================
    # 5. PRIORITY MONITORING
    # ==========================================

    priority_issues = db.execute("""
        SELECT
            i.id,
            i.title,
            i.category,
            i.floor,
            i.room,
            i.severity,
            i.priority_score,
            i.status,
            i.safety_flag,
            i.created_at,
            u.full_name AS student_name

        FROM issues AS i

        JOIN users AS u
        ON i.student_id = u.id

        WHERE i.status != 'Resolved'

        ORDER BY
            i.safety_flag DESC,
            i.priority_score DESC,
            i.created_at ASC

        LIMIT 5
    """).fetchall()

    # ==========================================
    # 6. CATEGORY ANALYTICS
    # ==========================================

    category_stats = db.execute("""
        SELECT
            category,
            COUNT(*) AS total

        FROM issues

        GROUP BY category

        ORDER BY total DESC, category ASC
    """).fetchall()

    # ==========================================
    # 7. RESOLUTION PERFORMANCE
    # ==========================================

    total_issues = stats["total"]
    resolved_issues = stats["resolved"]

    resolution_rate = (
        round((resolved_issues / total_issues) * 100, 1)
        if total_issues > 0 else 0
    )

    pending_issues = (
        total_issues - resolved_issues
    )
    
    # ==========================================
    # 8. MONTHLY ISSUE TRENDS (LAST 6 MONTHS)
    # ==========================================

    monthly_issues = db.execute("""
        SELECT
            strftime('%Y-%m', created_at) AS month,
            COUNT(*) AS total

        FROM issues

        WHERE created_at >=
            datetime('now', 'start of month', '-5 months')

        GROUP BY strftime('%Y-%m', created_at)

        ORDER BY month ASC
    """).fetchall()

    # ==========================================
    # 9. MONTHLY RESOLVED ISSUES
    # ==========================================

    monthly_resolved = db.execute("""
        SELECT
            strftime('%Y-%m', created_at) AS month,
            COUNT(*) AS total

        FROM issue_status_history

        WHERE new_status = 'Resolved'
        AND created_at >=
            datetime('now', 'start of month', '-5 months')

        GROUP BY strftime('%Y-%m', created_at)

        ORDER BY month ASC
    """).fetchall()

    # ==========================================
    # 10. AVERAGE RESOLUTION TIME
    # ==========================================

    resolution_time = db.execute("""
        SELECT
            AVG(
                (julianday(h.resolved_at) -
                 julianday(i.created_at)) * 24
            ) AS avg_hours

        FROM issues AS i

        JOIN (
            SELECT
                issue_id,
                MIN(created_at) AS resolved_at

            FROM issue_status_history

            WHERE new_status = 'Resolved'

            GROUP BY issue_id

        ) AS h

        ON i.id = h.issue_id
    """).fetchone()

    average_resolution_hours = (
        round(resolution_time["avg_hours"], 1)
        if resolution_time["avg_hours"] is not None
        else None
    )


    # ==========================================
    # 8. RENDER DASHBOARD
    # ==========================================

    return render_template(
        "admin/dashboard.html",

        stats=stats,

        total_students=total_students,
        student_stats=student_stats,

        total_votes=total_votes,

        recent_issues=recent_issues,
        priority_issues=priority_issues,

        category_stats=category_stats,

        resolution_rate=resolution_rate,
        pending_issues=pending_issues,
        monthly_issues=monthly_issues,
        monthly_resolved=monthly_resolved,
        average_resolution_hours=average_resolution_hours
    )
    
# ==========================================
# ADMIN - REPORTS & ANALYTICS
# ==========================================

@app.route("/admin/reports")
@login_required
def admin_reports():

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    # Date filters
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    conditions = []
    params = []

    if date_from:
        conditions.append("date(created_at) >= date(?)")
        params.append(date_from)

    if date_to:
        conditions.append("date(created_at) <= date(?)")
        params.append(date_to)

    where_clause = (
        "WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    # Overall report statistics
    stats = db.execute(f"""
        SELECT
            COUNT(*) AS total,

            COALESCE(SUM(
                CASE WHEN status = 'Submitted'
                THEN 1 ELSE 0 END
            ), 0) AS submitted,

            COALESCE(SUM(
                CASE WHEN status = 'Under Review'
                THEN 1 ELSE 0 END
            ), 0) AS under_review,

            COALESCE(SUM(
                CASE WHEN status = 'In Progress'
                THEN 1 ELSE 0 END
            ), 0) AS in_progress,

            COALESCE(SUM(
                CASE WHEN status = 'Resolved'
                THEN 1 ELSE 0 END
            ), 0) AS resolved,

            COALESCE(SUM(
                CASE WHEN safety_flag = 1
                THEN 1 ELSE 0 END
            ), 0) AS safety_flagged

        FROM issues
        {where_clause}
    """, params).fetchone()

    # Category report
    category_reports = db.execute(f"""
        SELECT category, COUNT(*) AS total
        FROM issues
        {where_clause}
        GROUP BY category
        ORDER BY total DESC
    """, params).fetchall()

    # Severity report
    severity_reports = db.execute(f"""
        SELECT severity, COUNT(*) AS total
        FROM issues
        {where_clause}
        GROUP BY severity
        ORDER BY severity DESC
    """, params).fetchall()

    # Monthly report
    monthly_reports = db.execute(f"""
        SELECT
            strftime('%Y-%m', created_at) AS month,
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'Resolved'
                THEN 1 ELSE 0 END) AS resolved
        FROM issues
        {where_clause}
        GROUP BY strftime('%Y-%m', created_at)
        ORDER BY month DESC
    """, params).fetchall()

    return render_template(
        "admin/reports.html",
        stats=stats,
        category_reports=category_reports,
        severity_reports=severity_reports,
        monthly_reports=monthly_reports,
        date_from=date_from,
        date_to=date_to
    )
    
# ==========================================
# ADMIN - EXPORT REPORT AS CSV
# ==========================================

@app.route("/admin/reports/export-csv")
@login_required
def admin_export_csv():

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    conditions = []
    params = []

    if date_from:
        conditions.append("date(i.created_at) >= date(?)")
        params.append(date_from)

    if date_to:
        conditions.append("date(i.created_at) <= date(?)")
        params.append(date_to)

    where_clause = (
        "WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    issues = db.execute(f"""
        SELECT
            i.id,
            u.full_name,
            u.student_id,
            u.email,
            i.title,
            i.category,
            i.floor,
            i.room,
            i.severity,
            i.priority_score,
            i.status,
            i.created_at

        FROM issues AS i

        JOIN users AS u
        ON i.student_id = u.id

        {where_clause}

        ORDER BY i.created_at DESC, i.id DESC

    """, params).fetchall()

    output = io.StringIO(newline="")
    output.write("\ufeff")

    writer = csv.writer(output)

    writer.writerow([
        "Issue ID",
        "Student Name",
        "Student ID",
        "Student Email",
        "Issue Title",
        "Category",
        "Floor",
        "Room",
        "Severity",
        "Priority Score",
        "Status",
        "Submitted Date"
    ])

    def safe_csv_value(value):
        value = "" if value is None else str(value)

        # Prevent spreadsheet formula execution
        if value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value

        return value

    for issue in issues:

        writer.writerow([
            safe_csv_value(issue["id"]),
            safe_csv_value(issue["full_name"]),
            safe_csv_value(issue["student_id"]),
            safe_csv_value(issue["email"]),
            safe_csv_value(issue["title"]),
            safe_csv_value(issue["category"]),
            safe_csv_value(issue["floor"]),
            safe_csv_value(issue["room"]),
            safe_csv_value(issue["severity"]),
            safe_csv_value(issue["priority_score"]),
            safe_csv_value(issue["status"]),
            safe_csv_value(issue["created_at"])
        ])

    filename = "CampusFix_Issue_Report.csv"

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
                f"attachment; filename={filename}"
        }
    )



# ==========================================
# ADMIN - ALL ISSUES PAGE
# ==========================================

@app.route("/admin/issues")
@login_required
def admin_issues():

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    issues = db.execute("""
        SELECT
            i.id,
            i.title,
            i.category,
            i.floor,
            i.room,
            i.severity,
            i.priority_score,
            i.status,
            i.created_at,
            u.full_name AS student_name
        FROM issues AS i
        JOIN users AS u ON i.student_id = u.id
        ORDER BY i.safety_flag DESC,
                 i.priority_score DESC,
                 i.created_at DESC
    """).fetchall()

    return render_template(
        "admin/issues.html",
        issues=issues
    )
    
# ==========================================
# ADMIN - VIEW ISSUE DETAILS
# ==========================================

@app.route("/admin/issues/<int:issue_id>")
@login_required
def admin_issue_details(issue_id):

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    issue = db.execute("""
        SELECT
            i.*,
            u.full_name AS student_name,
            u.student_id AS student_number,
            u.email AS student_email,
            u.phone_number AS student_phone
        FROM issues AS i
        JOIN users AS u ON i.student_id = u.id
        WHERE i.id = ?
    """, (issue_id,)).fetchone()

    if issue is None:
        return "Issue not found.", 404

    history = db.execute("""
        SELECT
            h.*,
            u.full_name AS admin_name
        FROM issue_status_history AS h
        JOIN users AS u ON h.changed_by = u.id
        WHERE h.issue_id = ?
        ORDER BY h.created_at DESC, h.id DESC
    """, (issue_id,)).fetchall()

    return render_template(
        "admin/issue_details.html",
        issue=issue,
        history=history,
        report_statuses=REPORT_STATUSES
    )

# ==========================================
# ADMIN - UPDATE ISSUE STATUS AND REMARKS
# ==========================================

@app.route(
    "/admin/issues/<int:issue_id>/update",
    methods=["POST"]
)
@login_required

def admin_update_issue(issue_id):

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    issue = db.execute("""
        SELECT
            id,
            student_id,
            title,
            status,
            admin_remarks
        FROM issues
        WHERE id = ?
    """, (issue_id,)).fetchone()

    if issue is None:
        return "Issue not found.", 404

    new_status = request.form.get("status", "").strip()
    remarks = request.form.get("admin_remarks", "").strip()

    if new_status not in REPORT_STATUSES:
        flash("Please select a valid issue status.", "error")
        return redirect(
            url_for("admin_issue_details", issue_id=issue_id)
        )

    if len(remarks) > 2000:
        flash("Admin remarks cannot exceed 2000 characters.", "error")
        return redirect(
            url_for("admin_issue_details", issue_id=issue_id)
        )

    old_status = issue["status"]
    old_remarks = issue["admin_remarks"] or ""

    status_changed = old_status != new_status
    remarks_changed = old_remarks != remarks

    if not status_changed and not remarks_changed:
        flash("No changes were made.", "info")
        return redirect(
            url_for("admin_issue_details", issue_id=issue_id)
        )

    try:

        # Update issue
        db.execute("""
            UPDATE issues
            SET status = ?,
                admin_remarks = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (new_status, remarks, issue_id))

        # Record status history
        if status_changed:

            db.execute("""
                INSERT INTO issue_status_history (
                    issue_id,
                    old_status,
                    new_status,
                    remarks,
                    changed_by
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                issue_id,
                old_status,
                new_status,
                remarks,
                int(current_user.id)
            ))

        db.commit()

    except Exception:
        db.rollback()
        raise

    # Send one notification if status or remarks changed
    if status_changed or remarks_changed:

        if status_changed and remarks_changed:

            message = (
                f"Your issue #{issue_id} - {issue['title']} "
                f"has a new status: {new_status}. "
                f"Admin remarks have also been updated: {remarks}"
            )

        elif status_changed:

            message = (
                f"Your issue #{issue_id} - {issue['title']} "
                f"has been updated from {old_status} "
                f"to {new_status}."
            )

        else:

            message = (
                f"Admin has added or updated remarks "
                f"for your issue #{issue_id}: {remarks}"
            )

        create_notification(
            user_id=int(issue["student_id"]),
            title="Issue Update",
            message=message,
            notification_type="issue_status_update",
            related_issue_id=issue_id
        )

    flash(
        "Issue updated successfully. Student notification sent.",
        "success"
    )

    return redirect(
        url_for("admin_issue_details", issue_id=issue_id)
    )


# ==========================================
# ADMIN - ACTIVATE / DEACTIVATE STUDENT
# ==========================================

@app.route(
    "/admin/students/<int:student_id>/toggle-status",
    methods=["POST"]
)
@login_required
def admin_toggle_student_status(student_id):

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    student = db.execute(
        """
        SELECT id, full_name, is_active
        FROM users
        WHERE id = ?
          AND role = 'student'
        """,
        (student_id,)
    ).fetchone()

    if student is None:
        flash("Student not found.", "error")
        return redirect(url_for("admin_students"))

    # Change account status
    new_status = 0 if student["is_active"] else 1

    db.execute(
        """
        UPDATE users
        SET is_active = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
          AND role = 'student'
        """,
        (new_status, student_id)
    )

    db.commit()

    if new_status == 0:
        flash(
            f"{student['full_name']}'s account has been deactivated.",
            "success"
        )
    else:
        flash(
            f"{student['full_name']}'s account has been reactivated.",
            "success"
        )

    return redirect(url_for("admin_students"))

    
# ==========================================
# ADMIN - STUDENT PROFILE DETAILS
# ==========================================

@app.route("/admin/students/<int:student_id>")
@login_required
def admin_student_details(student_id):

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    # Get student information
    student = db.execute(
        """
        SELECT
            id,
            full_name,
            student_id,
            email,
            phone_number,
            department,
            academic_session,
            semester,
            profile_picture,
            created_at,
            updated_at
        FROM users
        WHERE id = ?
          AND role = 'student'
        """,
        (student_id,)
    ).fetchone()

    if student is None:
        return "Student not found.", 404

    # Get student issue statistics
    issue_stats = db.execute(
        """
        SELECT
            COUNT(*) AS total_issues,

            SUM(
                CASE WHEN status = 'Resolved'
                THEN 1 ELSE 0 END
            ) AS resolved_issues,

            SUM(
                CASE WHEN status != 'Resolved'
                THEN 1 ELSE 0 END
            ) AS pending_issues

        FROM issues
        WHERE student_id = ?
        """,
        (student_id,)
    ).fetchone()

    # Get community votes cast by this student
    vote_stats = db.execute(
        """
        SELECT COUNT(*) AS total_votes
        FROM votes
        WHERE voter_id = ?
        """,
        (student_id,)
    ).fetchone()

    # Get recent issues reported by this student
    recent_issues = db.execute(
        """
        SELECT
            id,
            title,
            category,
            floor,
            room,
            severity,
            priority_score,
            status,
            created_at
        FROM issues
        WHERE student_id = ?
        ORDER BY created_at DESC
        LIMIT 10
        """,
        (student_id,)
    ).fetchall()

    return render_template(
        "admin/student_details.html",
        student=student,
        issue_stats=issue_stats,
        total_votes=vote_stats["total_votes"] or 0,
        recent_issues=recent_issues
    )
    
# ==========================================
# ADMIN - EDIT STUDENT PROFILE
# ==========================================

@app.route(
    "/admin/students/<int:student_id>/edit",
    methods=["GET", "POST"]
)
@login_required
def admin_edit_student(student_id):

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    student = db.execute(
        """
        SELECT *
        FROM users
        WHERE id = ? AND role = 'student'
        """,
        (student_id,)
    ).fetchone()

    if student is None:
        return "Student not found.", 404

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone_number = request.form.get("phone_number", "").strip()
        department = request.form.get("department", "").strip()
        academic_session = request.form.get("academic_session", "").strip()
        semester = request.form.get("semester", "").strip()

        if not full_name or not email:
            flash("Name and email are required.", "error")

            return redirect(
                url_for("admin_edit_student", student_id=student_id)
            )

        if len(full_name) > 150 or len(email) > 254:
            flash("Name or email is too long.", "error")

            return redirect(
                url_for("admin_edit_student", student_id=student_id)
            )

        if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
            flash("Please enter a valid email address.", "error")

            return redirect(
                url_for("admin_edit_student", student_id=student_id)
            )

        if len(phone_number) > 30 or len(department) > 150:
            flash("Phone number or department is too long.", "error")

            return redirect(
                url_for("admin_edit_student", student_id=student_id)
            )

        # Check whether another account already uses this email
        duplicate_email = db.execute(
            """
            SELECT id
            FROM users
            WHERE email = ? AND id != ?
            """,
            (email, student_id)
        ).fetchone()

        if duplicate_email:
            flash("This email is already used by another account.", "error")

            return redirect(
                url_for("admin_edit_student", student_id=student_id)
            )

        db.execute(
            """
            UPDATE users
            SET
                full_name = ?,
                email = ?,
                phone_number = ?,
                department = ?,
                academic_session = ?,
                semester = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND role = 'student'
            """,
            (
                full_name,
                email,
                phone_number,
                department,
                academic_session,
                semester,
                student_id
            )
        )

        db.commit()

        flash("Student profile updated successfully.", "success")

        return redirect(
            url_for(
                "admin_student_details",
                student_id=student_id
            )
        )

    return render_template(
        "admin/edit_student.html",
        student=student
    )


    
# ==========================================
# STUDENT FEATURE PAGES
# ==========================================

STUDENT_FEATURES= {
    "report-issue": {
        "title": "Report an Issue",
        "description": (
            "Report problems inside the CSE Department "
            "Building using location, category and severity."
        ),
        "icon": "i-plus"
    },

    "my-reports": {
        "title": "My Reports",
        "description": (
            "Review your submitted issues "
            "and track resolution progress."
        ),
        "icon": "i-file"
    },

    "community": {
        "title": "Community Issues",
        "description": (
            "Explore reports from other students "
            "and support important concerns."
        ),
        "icon": "i-users"
    },

    "notifications": {
        "title": "Notifications",
        "description": (
            "View updates about your submitted "
            "issues and department actions."
        ),
        "icon": "i-bell"
    },

    "profile": {
        "title": "My Profile",
        "description": (
            "View your registered CampusFix "
            "student account information."
        ),
        "icon": "i-user"
    }
}


@app.route("/student/<slug>")
@login_required
def student_page(slug):

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    feature = STUDENT_FEATURES.get(slug)

    if feature is None:
        return "Student page not found.", 404

    if slug == "profile":

        db = get_db()

        profile = db.execute(
            """
            SELECT
                id,
                full_name,
                student_id,
                email,
                role,
                phone_number,
                department,
                academic_session,
                semester,
                profile_picture,
                created_at,
                updated_at
            FROM users
            WHERE id = ?
            """,
            (int(current_user.id),)
        ).fetchone()

        return render_template(
            "student/profile.html",
            profile=profile,
            feature=feature,
            slug=slug
        )

    return render_template(
        "student/feature_page.html",
        feature=feature,
        slug=slug
    )


# ==========================================
# PROFILE INFORMATION UPDATE
# ==========================================

@app.route(
    "/student/profile/update",
    methods=["POST"]
)
@login_required
def update_profile():

    if current_user.role != "student":
        return "Access denied.", 403

    full_name = request.form.get(
        "full_name", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip().lower()

    phone_number = request.form.get(
        "phone_number", ""
    ).strip()

    department = request.form.get(
        "department", ""
    ).strip()

    academic_session = request.form.get(
        "academic_session", ""
    ).strip()

    semester = request.form.get(
        "semester", ""
    ).strip()

    if not full_name or not email:
        flash("Name and email are required.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if len(full_name) > 150:
        flash("Name is too long.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if len(email) > 254 or "@" not in email:
        flash("Please enter a valid email address.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if len(phone_number) > 30:
        flash("Phone number is too long.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if len(department) > 150:
        flash("Department name is too long.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if len(academic_session) > 30 or len(semester) > 30:
        flash("Academic information is too long.", "error")
        return redirect(url_for("student_page", slug="profile"))

    db = get_db()

    existing_email = db.execute(
        """
        SELECT id
        FROM users
        WHERE email = ? AND id != ?
        """,
        (email, int(current_user.id))
    ).fetchone()

    if existing_email:
        flash("This email is already registered.", "error")
        return redirect(url_for("student_page", slug="profile"))

    try:
        db.execute(
            """
            UPDATE users
            SET
                full_name = ?,
                email = ?,
                phone_number = ?,
                department = ?,
                academic_session = ?,
                semester = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                full_name,
                email,
                phone_number,
                department,
                academic_session,
                semester,
                int(current_user.id)
            )
        )

        db.commit()

    except sqlite3.IntegrityError:
        db.rollback()
        flash("Unable to update profile. Please try again.", "error")
        return redirect(url_for("student_page", slug="profile"))

    # Update current login session information
    current_user.full_name = full_name
    current_user.email = email

    flash("Profile updated successfully!", "success")

    return redirect(url_for("student_page", slug="profile"))

# ==========================================
# STUDENT - CHANGE PASSWORD PAGE
# ==========================================

@app.route("/student/change-password", methods=["GET"])
@login_required
def change_password_page():

    if current_user.role != "student":
        return "Access denied.", 403

    return render_template(
        "student/change_password.html"
    )




# ==========================================
# STUDENT - UPDATE ACCOUNT PASSWORD
# ==========================================

@app.route(
    "/student/change-password/update",
    methods=["POST"]
)
@login_required
def change_profile_password():

    if current_user.role != "student":
        return "Access denied.", 403

    current_password = request.form.get(
        "current_password", ""
    )

    new_password = request.form.get(
        "new_password", ""
    )

    confirm_password = request.form.get(
        "confirm_password", ""
    )

    db = get_db()

    user = db.execute(
        """
        SELECT password_hash
        FROM users
        WHERE id = ?
        """,
        (int(current_user.id),)
    ).fetchone()

    if user is None:
        flash("Account not found.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if not check_password_hash(
        user["password_hash"],
        current_password
    ):
        flash("Current password is incorrect.", "error")
        return redirect(url_for("change_password_page"))

    if len(new_password) < 8:
        flash(
            "New password must contain at least 8 characters.",
            "error"
        )
        return redirect(url_for("change_password_page"))

    if new_password != confirm_password:
        flash("New passwords do not match.", "error")
        return redirect(url_for("change_password_page"))

    if new_password == current_password:
        flash("Choose a different password.", "error")
        return redirect(url_for("change_password_page"))

    new_hash = generate_password_hash(new_password)

    db.execute(
        """
        UPDATE users
        SET password_hash = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (new_hash, int(current_user.id))
    )

    db.commit()

    flash(
        "Password changed successfully!",
        "success"
    )

    return redirect(
        url_for("student_page", slug="profile")
    )



# ==========================================
# PROFILE PICTURE UPLOAD
# ==========================================

@app.route(
    "/student/profile/upload-picture",
    methods=["POST"]
)
@login_required
def upload_profile_picture():

    if current_user.role != "student":
        return "Access denied.", 403

    picture = request.files.get("profile_picture")

    if picture is None or not picture.filename:
        flash("Please select a profile picture.", "error")
        return redirect(url_for("student_page", slug="profile"))

    if not allowed_profile_picture(picture.filename):
        flash("Only PNG, JPG, JPEG and WEBP images are allowed.", "error")
        return redirect(url_for("student_page", slug="profile"))

    extension = secure_filename(
        picture.filename.rsplit(".", 1)[1].lower()
    )

    filename = secrets.token_hex(16) + "." + extension

    upload_path = os.path.join(
        app.config["PROFILE_UPLOAD_FOLDER"],
        filename
    )

    db = get_db()

    old_picture = db.execute(
        """
        SELECT profile_picture
        FROM users
        WHERE id = ?
        """,
        (int(current_user.id),)
    ).fetchone()

    try:
        picture.save(upload_path)

        db.execute(
            """
            UPDATE users
            SET profile_picture = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (filename, int(current_user.id))
        )

        db.commit()

    except Exception:
        db.rollback()

        if os.path.exists(upload_path):
            os.remove(upload_path)

        flash("Unable to upload profile picture.", "error")
        return redirect(url_for("student_page", slug="profile"))

    # Remove the previous picture after successful update
    if old_picture and old_picture["profile_picture"]:

        old_filename = os.path.basename(
            old_picture["profile_picture"]
        )

        old_path = os.path.join(
            app.config["PROFILE_UPLOAD_FOLDER"],
            old_filename
        )

        if os.path.isfile(old_path):
            os.remove(old_path)

    flash("Profile picture updated successfully!", "success")

    return redirect(url_for("student_page", slug="profile"))
# ==========================================
# 13. LOGOUT
# ==========================================

@app.route(
    "/logout",
    methods=["POST"]
)
@login_required
def logout():

    logout_user()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(
        url_for("auth")
    )


# ==========================================
# 14. SYSTEM HEALTH CHECK
# ==========================================

@app.route("/health")
def health():

    return {
        "application": "CampusFix",
        "status": "running",
        "scope": "CSE Department Building"
    }
    
# ==========================================
# STUDENT ISSUE REPORTING
# ==========================================

ISSUE_CATEGORIES = [
    "Electrical & Fans",
    "Computers & Lab Equipment",
    "Projector & Classroom Equipment",
    "Internet & Network",
    "Furniture",
    "Cleanliness & Maintenance",
    "Safety Hazard",
    "Other"
]


@app.route("/student/report", methods=["GET", "POST"])
@login_required
def report_issue():

    # Only students can report issues
    if current_user.role != "student":
        return "Access denied: Students only.", 403

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        floor = request.form.get("floor", "").strip()
        room = request.form.get("room", "").strip()
        description = request.form.get(
            "description", ""
        ).strip()

        severity_raw = request.form.get(
            "severity", ""
        ).strip()

        # Validate title
        if not 8 <= len(title) <= 120:
            flash(
                "Issue title must contain 8 to 120 characters.",
                "error"
            )
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        # Validate category
        if category not in ISSUE_CATEGORIES:
            flash("Please select a valid category.", "error")
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        # Validate location
        if not 1 <= len(floor) <= 40:
            flash("Please enter a valid floor.", "error")
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        if not 1 <= len(room) <= 60:
            flash("Please enter a valid room or location.", "error")
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        # Validate severity
        if severity_raw not in ("1", "2", "3", "4", "5"):
            flash("Please select a valid severity level.", "error")
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        severity = int(severity_raw)

        # Validate description
        if not 20 <= len(description) <= 2000:
            flash(
                "Description must contain 20 to 2000 characters.",
                "error"
            )
            return render_template(
                "student/report_issue.html",
                categories=ISSUE_CATEGORIES,
                form_data=request.form
            ), 400

        # Safety-first review flag.
        # This is a student-submitted concern,
        # not a verified emergency assessment.
        safety_flag = 1 if category == "Safety Hazard" else 0

        
        # Initial score: severity * 10 + valid votes * 2.
        # New issues start with 0 votes.
        priority_score = severity * 10

        db = get_db()

        cursor = db.execute(
            """
            INSERT INTO issues (
                student_id,
                title,
                category,
                floor,
                room,
                severity,
                description,
                safety_flag,
                priority_score,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(current_user.id),
                title,
                category,
                floor,
                room,
                severity,
                description,
                safety_flag,
                priority_score,
                "Submitted"
            )
        )

        db.commit()

        issue_id = cursor.lastrowid

        # CREATE ISSUE SUBMISSION NOTIFICATION
        create_notification(
            user_id=int(current_user.id),
            title="Issue Submitted Successfully",
            message=f"Your issue #{issue_id} has been submitted successfully.",
            notification_type="issue_submitted",
            related_issue_id=issue_id
        )

        flash(
            f"Issue #{issue_id} submitted successfully!",
            "success"
        )

        return redirect(url_for("report_issue"))

    # GET request: show empty form
    return render_template(
        "student/report_issue.html",
        categories=ISSUE_CATEGORIES,
        form_data={}
    )

    
# ==========================================
# STUDENT MY REPORTS & ISSUE TRACKING
# ==========================================

REPORT_STATUSES = (
    "Submitted",
    "Under Review",
    "In Progress",
    "Resolved"
)


@app.route("/student/my-reports")
@login_required
def my_reports():

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()
    student_id = int(current_user.id)

    # Search and status filter
    search_query = request.args.get("q", "").strip()[:100]
    selected_status = request.args.get("status", "").strip()

    if selected_status not in REPORT_STATUSES:
        selected_status = ""

    # Dashboard-style summary for this student's reports
    summary = db.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'Submitted'
                     THEN 1 ELSE 0 END) AS submitted,
            SUM(CASE WHEN status = 'Under Review'
                     THEN 1 ELSE 0 END) AS under_review,
            SUM(CASE WHEN status = 'In Progress'
                     THEN 1 ELSE 0 END) AS in_progress,
            SUM(CASE WHEN status = 'Resolved'
                     THEN 1 ELSE 0 END) AS resolved
        FROM issues
        WHERE student_id = ?
        """,
        (student_id,)
    ).fetchone()

    # Only retrieve reports belonging to the logged-in student
    query = """
        SELECT id, title, category, floor, room,
               severity, status, created_at
        FROM issues
        WHERE student_id = ?
    """

    parameters = [student_id]

    if search_query:
        query += """
            AND (
                title LIKE ?
                OR category LIKE ?
                OR room LIKE ?
                OR floor LIKE ?
            )
        """
        keyword = f"%{search_query}%"
        parameters.extend([keyword] * 4)

    if selected_status:
        query += " AND status = ?"
        parameters.append(selected_status)

    query += " ORDER BY created_at DESC, id DESC"

    reports = db.execute(
        query,
        parameters
    ).fetchall()

    return render_template(
        "student/my_reports.html",
        reports=reports,
        summary=summary,
        search_query=search_query,
        selected_status=selected_status,
        statuses=REPORT_STATUSES
    )


@app.route("/student/my-reports/<int:issue_id>")
@login_required
def report_details(issue_id):

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    # Prevent students from viewing other students' reports
    issue = db.execute(
        """
        SELECT id, title, category, floor, room,
               severity, description, safety_flag,
               priority_score, status,
               created_at, updated_at
        FROM issues
        WHERE id = ? AND student_id = ?
        """,
        (issue_id, int(current_user.id))
    ).fetchone()

    if issue is None:
        return "Report not found.", 404

    return render_template(
        "student/report_details.html",
        issue=issue,
        statuses=REPORT_STATUSES
    )
    
# ==========================================
# 20. STUDENT COMMUNITY ISSUES
# ==========================================

@app.route("/student/community", methods=["GET"])
@login_required
def community():

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    # Search and category filters
    search_query = request.args.get("q", "").strip()[:100]
    selected_category = request.args.get("category", "").strip()

    if selected_category not in ISSUE_CATEGORIES:
        selected_category = ""

    # Retrieve community issues with vote information
    query = """
        SELECT
            i.id,
            i.student_id,
            i.title,
            i.category,
            i.floor,
            i.room,
            i.severity,
            i.description,
            i.safety_flag,
            i.priority_score,
            i.status,
            i.created_at,
            u.full_name AS student_name,

            COUNT(DISTINCT v.id) AS vote_count,

            MAX(
                CASE
                    WHEN v.voter_id = ? THEN 1
                    ELSE 0
                END
            ) AS has_voted

        FROM issues AS i

        JOIN users AS u
            ON i.student_id = u.id

        LEFT JOIN votes AS v
            ON i.id = v.issue_id

        WHERE 1 = 1
    """

    parameters = [int(current_user.id)]

    if search_query:
        query += """
            AND (
                i.title LIKE ?
                OR i.category LIKE ?
                OR i.room LIKE ?
                OR i.floor LIKE ?
            )
        """

        keyword = f"%{search_query}%"
        parameters.extend([keyword] * 4)

    if selected_category:
        query += " AND i.category = ?"
        parameters.append(selected_category)

    query += """
        GROUP BY i.id

        ORDER BY
            i.safety_flag DESC,
            i.priority_score DESC,
            i.created_at DESC
    """

    issues = db.execute(
        query,
        parameters
    ).fetchall()

    return render_template(
        "student/community.html",
        issues=issues,
        categories=ISSUE_CATEGORIES,
        search_query=search_query,
        selected_category=selected_category
    )


# ==========================================
# 21. COMMUNITY ISSUE VOTING
# ==========================================

@app.route(
    "/student/community/vote/<int:issue_id>",
    methods=["POST"]
)
@login_required
def vote_issue(issue_id):

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    # Find the issue
    issue = db.execute(
        """
        SELECT id, student_id, severity
        FROM issues
        WHERE id = ?
        """,
        (issue_id,)
    ).fetchone()

    if issue is None:
        return "Issue not found.", 404

    # Students cannot vote for their own issues
    if issue["student_id"] == int(current_user.id):

        flash(
            "You cannot vote for your own issue.",
            "error"
        )

        return redirect(url_for("community"))

    # Save one vote per student per issue
    try:

        db.execute(
            """
            INSERT INTO votes (issue_id, voter_id)
            VALUES (?, ?)
            """,
            (
                issue_id,
                int(current_user.id)
            )
        )

        # Recalculate priority using valid votes
        vote_count = db.execute(
            """
            SELECT COUNT(*) AS total
            FROM votes
            WHERE issue_id = ?
            """,
            (issue_id,)
        ).fetchone()["total"]

        new_priority_score = (
            issue["severity"] * 10
            + vote_count * 2
        )

        db.execute(
            """
            UPDATE issues
            SET priority_score = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                new_priority_score,
                issue_id
            )
        )

        db.commit()

        flash(
            "Your vote has been recorded successfully!",
            "success"
        )

    except sqlite3.IntegrityError:

        db.rollback()

        flash(
            "You have already voted for this issue.",
            "error"
        )

    return redirect(url_for("community"))



# ==========================================
# STUDENT NOTIFICATION SYSTEM
# ==========================================

def create_notification(
    user_id,
    title,
    message,
    notification_type="general",
    related_issue_id=None
):
    """Create a notification for a student."""

    db = get_db()

    db.execute(
        """
        INSERT INTO notifications (
            user_id,
            title,
            message,
            notification_type,
            related_issue_id
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            user_id,
            title,
            message,
            notification_type,
            related_issue_id
        )
    )

    db.commit()


# ==========================================
# NOTIFICATION PAGE
# ==========================================

@app.route("/student/notifications")
@login_required
def notifications():

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    notification_list = db.execute(
        """
        SELECT *
        FROM notifications
        WHERE user_id = ?
        ORDER BY created_at DESC, id DESC
        """,
        (int(current_user.id),)
    ).fetchall()

    unread_count = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM notifications
        WHERE user_id = ? AND is_read = 0
        """,
        (int(current_user.id),)
    ).fetchone()["total"]

    return render_template(
        "student/notifications.html",
        notifications=notification_list,
        unread_count=unread_count
    )


# ==========================================
# UNREAD NOTIFICATION COUNT (AJAX)
# ==========================================

@app.route("/student/notifications/count")
@login_required
def notification_count():

    if current_user.role != "student":
        return jsonify({"error": "Access denied"}), 403

    db = get_db()

    result = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM notifications
        WHERE user_id = ? AND is_read = 0
        """,
        (int(current_user.id),)
    ).fetchone()

    return jsonify({
        "unread_count": result["total"]
    })


# ==========================================
# MARK ONE NOTIFICATION AS READ
# ==========================================

@app.route(
    "/student/notifications/read/<int:notification_id>",
    methods=["POST"]
)
@login_required
def mark_notification_read(notification_id):

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    db.execute(
        """
        UPDATE notifications
        SET is_read = 1
        WHERE id = ? AND user_id = ?
        """,
        (
            notification_id,
            int(current_user.id)
        )
    )

    db.commit()

    return redirect(url_for("notifications"))


# ==========================================
# MARK ALL NOTIFICATIONS AS READ
# ==========================================

@app.route(
    "/student/notifications/read-all",
    methods=["POST"]
)
@login_required
def mark_all_notifications_read():

    if current_user.role != "student":
        return "Access denied: Students only.", 403

    db = get_db()

    db.execute(
        """
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = ?
        """,
        (int(current_user.id),)
    )

    db.commit()

    flash("All notifications marked as read.", "success")

    return redirect(url_for("notifications"))
# ADMIN STUDENTS LIST

@app.route("/admin/students")
@login_required
def admin_students():

    if current_user.role != "admin":
        return "Access denied.", 403

    db = get_db()

    students = db.execute("""
        SELECT *
        FROM users
        WHERE role = 'student'
        ORDER BY id DESC
    """).fetchall()

    return render_template(
        "admin/students.html",
        students=students
    )
    
# ==========================================
# ADMIN - DATABASE OVERVIEW
# ==========================================

@app.route("/admin/database")
@login_required
def admin_database():

    if current_user.role != "admin":
        return "Access denied: Administrators only.", 403

    db = get_db()

    # Get all application database tables
    table_records = db.execute("""
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
          AND name NOT LIKE 'sqlite_%'
        ORDER BY name
    """).fetchall()

    tables = []
    total_records = 0

    # Count records in each table
    for record in table_records:

        table_name = record["name"]

        # Table names originate from sqlite_master.
        # Quote identifiers safely for SQLite.
        safe_name = '"' + table_name.replace('"', '""') + '"'

        count = db.execute(
            f"SELECT COUNT(*) AS total FROM {safe_name}"
        ).fetchone()["total"]

        columns = db.execute(
            f"PRAGMA table_info({safe_name})"
        ).fetchall()

        tables.append({
            "name": table_name,
            "records": count,
            "columns": len(columns)
        })

        total_records += count

    # Database file information
    database_path = current_app.config["DATABASE"]

    if os.path.exists(database_path):
        database_size = os.path.getsize(database_path)
        database_size_mb = round(
            database_size / (1024 * 1024), 3
        )
    else:
        database_size_mb = 0

    # Overall statistics
    overview = {
        "total_tables": len(tables),
        "total_records": total_records,
        "database_size": database_size_mb
    }

    return render_template(
        "admin/database.html",
        tables=tables,
        overview=overview,
        database_path=database_path
    )



# ==========================================
# 15. RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
