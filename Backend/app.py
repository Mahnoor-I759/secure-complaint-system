from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity, get_jwt
from flask_bcrypt import Bcrypt
from config import Config
from models import db, User, Complaint, ComplaintLog
from datetime import datetime
from sqlalchemy import inspect as sa_inspect, text as sa_text
import re
import os
from dotenv import load_dotenv

load_dotenv()  # Load variables from .env

app = Flask(__name__)

# ── Restrictive CORS policy (no wildcard) ──────────────────
# CORS(app) previously reflected ANY origin (Access-Control-Allow-Origin: *),
# letting arbitrary websites call this API and read the responses (CWE-942).
# Only origins listed in CORS_ORIGINS (comma-separated) are allowed now.
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",")
    if origin.strip()
]
CORS(app, origins=ALLOWED_ORIGINS)

# --- SECURITY CONFIGURATION ---
# JWT secret key loaded from environment — never hard-coded
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY")
if not app.config["JWT_SECRET_KEY"]:
    raise RuntimeError("JWT_SECRET_KEY is not set in environment variables")

app.config['JWT_VERIFY_SUB'] = False
jwt = JWTManager(app)

# ── JWT revocation (logout) ─────────────────────────────────
# Tokens issued at login carry a unique "jti" claim. Once a user logs out,
# that jti is added to BLOCKLIST and every subsequent request carrying it
# is rejected with 401 Unauthorized.
BLOCKLIST = set()


@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    return jwt_payload.get("jti") in BLOCKLIST


# ── M2-F07: JWT failures return generic JSON ───────────────
# flask-jwt-extended's default loaders echo internal details such as
# "Signature verification failed" or "Token has been revoked". Every JWT
# rejection (missing/invalid/expired/revoked) now returns one clean 401.
def _jwt_unauthorized_response(*_args, **_kwargs):
    return jsonify({"message": "Unauthorized"}), 401


jwt.unauthorized_loader(_jwt_unauthorized_response)
jwt.invalid_token_loader(_jwt_unauthorized_response)
jwt.expired_token_loader(_jwt_unauthorized_response)
jwt.revoked_token_loader(_jwt_unauthorized_response)


app.config.from_object(Config)

db.init_app(app)
bcrypt = Bcrypt(app)


# ── Header hardening ───────────────────────────────────────
# Applied to EVERY response (including errors):
#   * Server                    -> removed, no stack/version disclosure (M1-06c)
#   * X-Frame-Options           -> DENY, blocks framing/clickjacking (M2-F02)
#   * Content-Security-Policy   -> no external sources + frame-ancestors 'none'
#                                  (M2-F02 framing, M2-F05 restrictive CSP)
#   * X-Content-Type-Options    -> nosniff, no MIME sniffing (M2-F06)
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@app.after_request
def apply_security_headers(response):
    response.headers.pop("Server", None)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# ── Clean JSON error responses (M2-F07) ────────────────────
# Flask/JWT defaults leak framework, JWT and (when debug is on) stack-trace
# details as HTML. Every error now returns one non-technical JSON message.

@app.errorhandler(400)
def handle_bad_request(error):
    return jsonify({"message": "Bad request"}), 400


@app.errorhandler(401)
def handle_unauthorized(error):
    return jsonify({"message": "Unauthorized"}), 401


@app.errorhandler(404)
def handle_not_found(error):
    return jsonify({"message": "Resource not found"}), 404


@app.errorhandler(500)
def handle_internal_error(error):
    return jsonify({"message": "Internal server error"}), 500


# ── Helpers ─────────────────────────────────────────────────

def sanitize_text(value: str) -> str:
    """Strip leading/trailing whitespace and collapse internal runs of
    whitespace to a single space. Returns a clean string."""
    return re.sub(r'\s+', ' ', value.strip())


# ── Complaint status rules (M2-F03) ────────────────────────
# Only these status values may ever be stored...
ALLOWED_STATUSES = ("Pending", "In Progress", "Resolved")

# ...and only these transitions are permitted between them.
ALLOWED_STATUS_TRANSITIONS = {
    "Pending": {"In Progress", "Resolved"},
    "In Progress": {"Pending", "Resolved"},
    "Resolved": {"Pending"},  # reopen only; rework starts from Pending
}


# ============================================================
# AUTHENTICATION & REGISTRATION
# ============================================================

@app.route('/')
def home():
    return "Complaint System API Running"


@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')

    if not username or not email or not password:
        return jsonify({"message": "All fields are required"}), 400

    email_pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    if not re.match(email_pattern, email):
        return jsonify({"message": "Invalid email format"}), 400

    if len(password) < 6:
        return jsonify({"message": "Password must be at least 6 characters"}), 400

    existing_user = User.query.filter_by(email=email).first()
    if existing_user:
        return jsonify({"message": "Email already registered"}), 400

    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
    new_user = User(username=username, email=email, password=hashed_password)
    db.session.add(new_user)
    db.session.commit()

    return jsonify({"message": "User registered successfully"})


@app.route('/register-admin', methods=['POST'])
def register_admin():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    admin_code = data.get('admin_code')

    # Admin registration code loaded from environment
    SECRET_ADMIN_CODE = os.getenv("ADMIN_SECRET_CODE")
    if not SECRET_ADMIN_CODE:
        return jsonify({"message": "Admin registration is not configured"}), 500

    if admin_code != SECRET_ADMIN_CODE:
        return jsonify({"message": "Invalid admin registration code"}), 403

    if not username or not email or not password:
        return jsonify({"message": "All fields are required"}), 400

    email_pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    if not re.match(email_pattern, email):
        return jsonify({"message": "Invalid email format"}), 400

    if len(password) < 6:
        return jsonify({"message": "Password must be at least 6 characters"}), 400

    existing_user = User.query.filter_by(email=email).first()
    if existing_user:
        return jsonify({"message": "Email already registered"}), 400

    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
    new_user = User(username=username, email=email, password=hashed_password, role='admin')
    db.session.add(new_user)
    db.session.commit()

    return jsonify({"message": "Admin registered successfully"})


# ── Brute-force protection for /login ───────────────────────
# A maximum of 3 failed attempts is allowed per IP and per email.
# The 4th attempt is rejected with HTTP 429 before credentials are checked.
LOGIN_MAX_FAILED_ATTEMPTS = 3
_login_failures = {}


def _login_failure_keys():
    data = request.get_json(silent=True) or {}
    email = data.get('email')
    keys = [f"ip:{request.remote_addr}"]
    if email:
        keys.append(f"email:{str(email).lower()}")
    return keys


def _is_login_blocked(keys):
    return any(
        _login_failures.get(key, 0) >= LOGIN_MAX_FAILED_ATTEMPTS
        for key in keys
    )


def _record_login_failure(keys):
    for key in keys:
        _login_failures[key] = _login_failures.get(key, 0) + 1


def _clear_login_failures(keys):
    for key in keys:
        _login_failures.pop(key, None)


@app.route('/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get('email')
    password = data.get('password')

    failure_keys = _login_failure_keys()

    if _is_login_blocked(failure_keys):
        return jsonify({
            "message": "Too many failed login attempts. "
                       "This IP address and email are temporarily blocked. "
                       "Please try again later."
        }), 429

    user = User.query.filter_by(email=email).first()

    if user and bcrypt.check_password_hash(user.password, password):
        _clear_login_failures(failure_keys)
        token = create_access_token(identity=str(user.id))
        return jsonify({
            "message": "Login successful",
            "token": token,
            "role": user.role,
            "username": user.username
        })

    _record_login_failure(failure_keys)
    return jsonify({"message": "Invalid email or password"}), 401


@app.route('/logout', methods=['POST'])
@jwt_required()
def logout():
    """Revoke the current access token by adding its jti to the BLOCKLIST."""
    BLOCKLIST.add(get_jwt()["jti"])
    return jsonify({"message": "Successfully logged out"}), 200


# ============================================================
# USER ROUTES
# ============================================================

@app.route('/dashboard', methods=['GET'])
@jwt_required()
def dashboard():
    current_user = get_jwt_identity()
    return jsonify({"message": "Protected data accessed", "user_id": current_user})


@app.route('/me', methods=['GET'])
@jwt_required()
def get_me():
    current_user_id = get_jwt_identity()
    user = User.query.get(current_user_id)
    if not user:
        return jsonify({"message": "User not found"}), 404
    return jsonify({"id": user.id, "username": user.username, "email": user.email, "role": user.role})


@app.route('/complaints', methods=['POST'])
@jwt_required()
def submit_complaint():
    current_user = get_jwt_identity()
    data = request.get_json()

    # ── 1. Accept only the expected fields ──────────────────
    # Any extra keys in the payload (e.g. user_id, status, role) are silently
    # ignored — the complaint is always created for the authenticated user
    # and always starts with the default 'Pending' status.
    raw_title = data.get('title')
    raw_description = data.get('description')

    if not raw_title or not raw_description:
        return jsonify({"message": "Title and description are required"}), 400

    # ── 2. Sanitize inputs ──────────────────────────────────
    title = sanitize_text(str(raw_title))
    description = sanitize_text(str(raw_description))

    if len(title) == 0 or len(description) == 0:
        return jsonify({"message": "Title and description cannot be blank"}), 400
    if len(title) > 200:
        return jsonify({"message": "Title too long (max 200 characters)"}), 400
    if len(description) > 1000:
        return jsonify({"message": "Description too long (max 1000 characters)"}), 400

    # ── 3. Duplicate check ──────────────────────────────────
    # Case-insensitive comparison so "My Issue" and "my issue" are treated as the same
    existing = Complaint.query.filter(
        Complaint.user_id == current_user,
        Complaint.is_deleted.is_(False),
        db.func.lower(Complaint.title) == title.lower(),
        db.func.lower(Complaint.description) == description.lower()
    ).first()

    if existing:
        return jsonify({"message": "You have already submitted this complaint"}), 409

    # ── 4. Persist ──────────────────────────────────────────
    new_complaint = Complaint(title=title, description=description, user_id=current_user)
    db.session.add(new_complaint)
    db.session.commit()

    return jsonify({"message": "Complaint submitted successfully"})


@app.route('/my-complaints', methods=['GET'])
@jwt_required()
def get_my_complaints():
    current_user = get_jwt_identity()
    complaints = Complaint.query.filter_by(user_id=current_user) \
        .filter(Complaint.is_deleted.is_(False)).all()
    complaint_list = [{
        "id": c.id,
        "title": c.title,
        "description": c.description,
        "status": c.status
    } for c in complaints]
    return jsonify(complaint_list)


@app.route('/delete-complaint/<int:complaint_id>', methods=['DELETE'])
@jwt_required()
def delete_complaint(complaint_id):
    current_user = get_jwt_identity()
    complaint = Complaint.query.get(complaint_id)

    if not complaint or complaint.is_deleted:
        return jsonify({"message": "Complaint not found"}), 404

    if str(complaint.user_id) != str(current_user):
        return jsonify({"message": "Unauthorized: You can only delete your own complaints"}), 403

    # ── M2-F04: soft delete ────────────────────────────────
    # The complaint row and its ComplaintLog audit history are preserved;
    # the complaint is only hidden from every normal list.
    complaint.is_deleted = True
    db.session.commit()

    return jsonify({"message": "Complaint deleted successfully"})


# ============================================================
# ADMIN ROUTES
# ============================================================

@app.route('/admin/dashboard', methods=['GET'])
@jwt_required()
def admin_dashboard():
    current_user = get_jwt_identity()
    user = User.query.get(current_user)
    if user.role != 'admin':
        return jsonify({"message": "Access denied"}), 403
    return jsonify({"message": "Welcome Admin"})


@app.route('/admin/complaints', methods=['GET'])
@jwt_required()
def view_all_complaints():
    current_user = get_jwt_identity()
    user = User.query.get(current_user)
    if user.role != 'admin':
        return jsonify({"message": "Access denied"}), 403

    complaints = Complaint.query.filter(Complaint.is_deleted.is_(False)).all()
    complaint_list = [{
        "id": c.id,
        "title": c.title,
        "description": c.description,
        "status": c.status,
        "user_id": c.user_id
    } for c in complaints]
    return jsonify(complaint_list)


@app.route('/admin/update-status/<int:complaint_id>', methods=['PUT'])
@jwt_required()
def update_complaint_status(complaint_id):
    current_user = get_jwt_identity()
    user = User.query.get(current_user)
    if user.role != 'admin':
        return jsonify({"message": "Access denied"}), 403

    complaint = Complaint.query.get(complaint_id)
    if not complaint or complaint.is_deleted:
        return jsonify({"message": "Complaint not found"}), 404

    data = request.get_json(silent=True) or {}
    old_status = complaint.status
    new_status = data.get('status')

    # ── M2-F03: value must be on the allowlist ─────────────
    if new_status not in ALLOWED_STATUSES:
        return jsonify({
            "message": "Invalid status value. Allowed statuses: "
                       + ", ".join(ALLOWED_STATUSES)
        }), 400

    # ── M2-F03: transition must be allowed ─────────────────
    if new_status == old_status:
        return jsonify({"message": "Complaint already has that status"}), 400
    if new_status not in ALLOWED_STATUS_TRANSITIONS.get(old_status, set()):
        return jsonify({
            "message": f"Invalid status transition from '{old_status}' "
                       f"to '{new_status}'"
        }), 400

    complaint.status = new_status

    log = ComplaintLog(
        complaint_id=complaint.id,
        admin_id=user.id,
        old_status=old_status,
        new_status=new_status
    )
    db.session.add(log)
    db.session.commit()

    return jsonify({"message": "Complaint status updated successfully"})


@app.route('/admin/delete-complaint/<int:complaint_id>', methods=['DELETE'])
@jwt_required()
def admin_delete_complaint(complaint_id):
    current_user = get_jwt_identity()
    user = User.query.get(current_user)
    if user.role != 'admin':
        return jsonify({"message": "Access denied"}), 403

    complaint = Complaint.query.get(complaint_id)
    if not complaint or complaint.is_deleted:
        return jsonify({"message": "Complaint not found"}), 404

    # ── M2-F04: soft delete keeps the row + audit history ──
    complaint.is_deleted = True
    db.session.commit()

    return jsonify({"message": "Complaint deleted successfully"})


@app.route('/admin/users', methods=['GET'])
@jwt_required()
def get_all_users():
    current_user = get_jwt_identity()
    user = User.query.get(current_user)
    if user.role != 'admin':
        return jsonify({"message": "Access denied"}), 403

    users = User.query.all()
    user_list = [{
        "id": u.id,
        "username": u.username,
        "email": u.email,
        "role": u.role
    } for u in users]
    return jsonify(user_list)


@app.route('/admin/update-role/<int:user_id>', methods=['PUT'])
@jwt_required()
def update_user_role(user_id):
    current_user = get_jwt_identity()
    admin = User.query.get(current_user)
    if admin.role != 'admin':
        return jsonify({"message": "Access denied"}), 403

    target_user = User.query.get(user_id)
    if not target_user:
        return jsonify({"message": "User not found"}), 404

    if str(target_user.id) == str(current_user):
        return jsonify({"message": "Cannot change your own role"}), 400

    data = request.get_json()
    new_role = data.get('role')
    if new_role not in ['user', 'admin']:
        return jsonify({"message": "Invalid role. Must be 'user' or 'admin'"}), 400

    target_user.role = new_role
    db.session.commit()

    return jsonify({"message": f"User role updated to {new_role}"})


def _ensure_soft_delete_column():
    """Add Complaint.is_deleted to databases created before M2-F04.

    db.create_all() never alters an existing table, so databases that
    already contain `complaints` need the column added explicitly.
    """
    columns = [col["name"] for col in sa_inspect(db.engine).get_columns("complaints")]
    if "is_deleted" not in columns:
        db.session.execute(sa_text(
            "ALTER TABLE complaints ADD COLUMN is_deleted "
            "BOOLEAN NOT NULL DEFAULT FALSE"
        ))
        db.session.commit()


with app.app_context():
    db.create_all()
    _ensure_soft_delete_column()

if __name__ == '__main__':
    # Serve with waitress instead of Flask's Werkzeug development server.
    #   debug=False            -> debugger/pin disabled
    #   ident=None             -> no "Server:" header is emitted
    from waitress import serve

    app.debug = False
    serve(app, host='0.0.0.0', port=5000, ident=None)
