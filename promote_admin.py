
from app import app, get_db

with app.app_context():

    email = input("Enter your registered student email: ").strip().lower()

    db = get_db()

    user = db.execute(
        """
        SELECT id, full_name, email, role
        FROM users
        WHERE email = ?
        """,
        (email,)
    ).fetchone()

    if user is None:
        print("Student account not found.")

    elif user["role"] == "admin":
        print("This account is already an administrator.")

    else:
        confirm = input(
            f"Promote {user['full_name']} to Admin? (yes/no): "
        ).strip().lower()

        if confirm == "yes":

            db.execute(
                """
                UPDATE users
                SET role = 'admin'
                WHERE id = ?
                """,
                (user["id"],)
            )

            db.commit()

            print("Admin account created successfully!")

        else:
            print("Operation cancelled.")
