import sqlite3
import bcrypt

# ---- Passwords & validation ------------------------------------------------

def has_uppercase(password):     #Return True if password contains at least one uppercase letter.
    return any(char.isupper() for char in (password or ""))


def generate_hash(password):     #Turn a passcode into a bcrypt hash (returned as text).
    byte_password = password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(byte_password, salt)
    return hashed.decode("utf-8")


def is_valid_hash(password, hashed):   #True if the password matches the stored hash.
    if not password or not hashed:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


# ---- SQL: create, read, update, delete -------------------------------------

def add_user(conn, username, password_hash, role="analyst"):    #INSERT one analyst. Raises sqlite3.IntegrityError if the username is taken.
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (username, password_hash, role),
    )
    conn.commit()


def get_user(conn, username):      #SELECT one user: (id, username, password_hash, role), or None.
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cur.fetchone()


def get_all_users(conn):          #SELECT every user.
    cur = conn.cursor()
    cur.execute("SELECT * FROM users")
    return cur.fetchall()


def update_role(conn, username, new_role):   #UPDATE one user's role.
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = ? WHERE username = ?", (new_role, username))
    conn.commit()


def delete_user(conn, username):            #DELETE one user. (Without the WHERE it would delete everybody!)
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE username = ?", (username,))
    conn.commit()


# ---- Register and log in (using the SQLite database) -----------------------

def register_user(conn, username, password, role="analyst"):   #Register a new analyst in SQLite. Returns (True or False, message)
    username = (username or "").strip()
    if username == "":
        return False, "Please enter an analyst name."
    if len(password or "") < 8:
        return False, "Passcode must be at least 8 characters."
    if not has_uppercase(password):
        return False, "Passcode must contain at least one uppercase letter."

    try:
        add_user(conn, username, generate_hash(password), role=role)
    except sqlite3.IntegrityError:  # Enforced by UNIQUE COLLATE NOCASE on username
        return False, "That analyst name is already taken."

    return True, f"Registered {username}. You can log in now."


def login_user(conn, username, password):   #Check an analyst name and passcode. Returns (True or False, message, role).
    username = (username or "").strip()
    user = get_user(conn, username)
    # Row order from schema: (id, username, password_hash, role)
    if user is not None and is_valid_hash(password, user[2]):
        role = user[3] or "analyst"
        return True, f"Welcome back, {user[1]}!", role

    return False, "Incorrect analyst name or passcode.", ""


def migrate_users_file(conn, path, default_role="analyst"):    #Copy users from a legacy text file into SQLite. Returns how many were added.
    if not path.exists():
        return 0
    added = 0
    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line or "," not in line:
                continue
            name, password_hash = line.split(",", 1)
            name = name.strip()
            password_hash = password_hash.strip()
            if name and password_hash and get_user(conn, name) is None:
                add_user(conn, name, password_hash, role=default_role)
                added += 1
    return added
