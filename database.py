
import sqlite3
from flask import current_app, g


def get_db():
    """Get a SQLite connection for the current request."""

    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"]
        )

        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(error=None):
    """Close database connection after request."""

    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():
    """Create and safely update CampusFix database tables."""

    db = get_db()

    # ==========================================
    # USERS TABLE
    # ==========================================

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            full_name TEXT NOT NULL,
            student_id TEXT UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'student'
                CHECK (role IN ('student', 'admin')),

            phone_number TEXT DEFAULT '',
            department TEXT DEFAULT 'Computer Science and Engineering',
            academic_session TEXT DEFAULT '',
            semester TEXT DEFAULT '',
            profile_picture TEXT DEFAULT '',

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            updated_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ==========================================
    # SAFE DATABASE MIGRATION
    # Add missing profile columns to old database
    # ==========================================

    existing_columns = {
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    }

    new_columns = {
        "phone_number": "TEXT DEFAULT ''",
        "department": "TEXT DEFAULT 'Computer Science and Engineering'",
        "academic_session": "TEXT DEFAULT ''",
        "semester": "TEXT DEFAULT ''",
        "profile_picture": "TEXT DEFAULT ''",
        "updated_at": "TEXT DEFAULT CURRENT_TIMESTAMP",
        "is_active": "INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))"
    }

    for column_name, column_type in new_columns.items():

        if column_name not in existing_columns:

            db.execute(
                f"""
                ALTER TABLE users
                ADD COLUMN {column_name} {column_type}
                """
            )

    # ==========================================
    # USERS INDEX
    # ==========================================

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_users_email
        ON users(email)
    """)

    # ==========================================
    # ISSUES TABLE
    # ==========================================

    db.execute("""
        CREATE TABLE IF NOT EXISTS issues (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            student_id INTEGER NOT NULL,

            title TEXT NOT NULL,
            category TEXT NOT NULL,

            floor TEXT NOT NULL,
            room TEXT NOT NULL,

            severity INTEGER NOT NULL
                CHECK (severity BETWEEN 1 AND 5),

            description TEXT NOT NULL,

            safety_flag INTEGER NOT NULL DEFAULT 0
                CHECK (safety_flag IN (0, 1)),

            priority_score INTEGER NOT NULL DEFAULT 0,

            status TEXT NOT NULL DEFAULT 'Submitted'
                CHECK (
                    status IN (
                        'Submitted',
                        'Under Review',
                        'In Progress',
                        'Resolved'
                    )
                ),

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            updated_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (student_id)
                REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_issues_student
        ON issues(student_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_issues_priority
        ON issues(safety_flag DESC, priority_score DESC)
    """)
    
    # ==========================================
    # ISSUE TABLE MIGRATION
    # Add admin remarks safely
    # ==========================================

    existing_issue_columns = {
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(issues)"
        ).fetchall()
    }

    if "admin_remarks" not in existing_issue_columns:

        db.execute("""
            ALTER TABLE issues
            ADD COLUMN admin_remarks TEXT DEFAULT ''
        """)

    # ==========================================
    # ISSUE STATUS HISTORY TABLE
    # ==========================================

    db.execute("""
        CREATE TABLE IF NOT EXISTS issue_status_history (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            issue_id INTEGER NOT NULL,

            old_status TEXT NOT NULL,
            new_status TEXT NOT NULL,

            remarks TEXT DEFAULT '',

            changed_by INTEGER NOT NULL,

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (issue_id)
                REFERENCES issues(id)
                ON DELETE CASCADE,

            FOREIGN KEY (changed_by)
                REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_issue_history
        ON issue_status_history(issue_id, created_at)
    """)


    # ==========================================
    # COMMUNITY VOTING TABLE
    # ==========================================

    db.execute("""
        CREATE TABLE IF NOT EXISTS votes (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            issue_id INTEGER NOT NULL,
            voter_id INTEGER NOT NULL,

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (issue_id)
                REFERENCES issues(id)
                ON DELETE CASCADE,

            FOREIGN KEY (voter_id)
                REFERENCES users(id)
                ON DELETE CASCADE,

            UNIQUE (issue_id, voter_id)
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_votes_issue
        ON votes(issue_id)
    """)

    # ==========================================
    # STUDENT NOTIFICATIONS TABLE
    # ==========================================

    db.execute("""
        CREATE TABLE IF NOT EXISTS notifications (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            user_id INTEGER NOT NULL,

            title TEXT NOT NULL,
            message TEXT NOT NULL,

            notification_type TEXT NOT NULL
                DEFAULT 'general',

            related_issue_id INTEGER,

            is_read INTEGER NOT NULL DEFAULT 0
                CHECK (is_read IN (0, 1)),

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
                REFERENCES users(id)
                ON DELETE CASCADE,

            FOREIGN KEY (related_issue_id)
                REFERENCES issues(id)
                ON DELETE SET NULL
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_notifications_user
        ON notifications(user_id, is_read, created_at)
    """)

    # ==========================================
    # COMMIT CHANGES
    # ==========================================

    db.commit()


def init_app(app):
    """Connect database lifecycle to Flask application."""

    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()
