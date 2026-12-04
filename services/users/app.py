"""Users and Identity Management Service (port 5001).

Developed by: Hassane El Khatib
"""

from flask import g, request

from common.app_factory import create_app, run_service
from common.auth import (
    MFA_PENDING,
    check_password,
    create_mfa_pending_token,
    create_token,
    decode_token,
    deny,
    hash_password,
    optional_user,
    require_roles,
    require_service_or_roles,
)
from common.clients import log_event, notify
from common.config import JWT_EXPIRY_MINUTES
from common.constants import ACCOUNT_STATUSES, ADMIN, ANALYST, AUDITOR, REGULAR, ROLES
from common.errors import AuthError, ConflictError, ForbiddenError, NotFoundError, ValidationError
from common.rate_limit import client_ip, rate_limit
from common.responses import success
from common.validators import Validator
from services.users.mfa import MfaRepository, matching_step, new_secret, provisioning_uri
from services.users.repository import UserRepository

app = create_app("users")
users = UserRepository()
mfa = MfaRepository()

MFA_ROLES = (ADMIN, ANALYST)

REGISTER_FIELDS = ["full_name", "username", "email", "password", "department", "role"]
SELF_UPDATABLE = ["full_name", "email", "department"]
ADMIN_UPDATABLE = SELF_UPDATABLE + ["role", "account_status"]


def find_user_or_404(user_id):
    """Return the user or raise NotFoundError."""
    user = users.get_by_id(user_id)
    if user is None:
        raise NotFoundError(f"User {user_id} not found")
    return user


def login_rate_key():
    """Rate-limit key for the login form: the client address plus the account being tried.

    The account is resolved first, so "admin" and "admin@sidrms.com" share one counter: an attacker
    cannot double the attempts by alternating username and email. Colleagues behind the same office
    address are not blocked by each other's typos, because each account has its own counter.
    """
    data = request.get_json(silent=True)
    identifier = (data.get("username") or data.get("email")) if isinstance(data, dict) else None
    account = "-"
    if isinstance(identifier, str) and 0 < len(identifier.strip()) <= 120:
        user = users.get_by_login(identifier.strip())
        account = f"user-{user.user_id}" if user else identifier.strip().lower()
    return f"login:{client_ip()}:{account}"


def mfa_rate_key():
    """Rate-limit key for the second login step: the account named in the MFA token.

    A 6-digit code has only a million values, so the guesses are counted per account,
    whatever address they come from; a request without a valid MFA token is counted per address.
    """
    data = request.get_json(silent=True)
    token = data.get("mfa_token") if isinstance(data, dict) else None
    if isinstance(token, str) and token.strip():
        try:
            pending = decode_token(token.strip())
        except AuthError:
            pending = {}
        if pending.get("type") == MFA_PENDING and pending.get("user_id"):
            return f"login_mfa:user-{pending['user_id']}"
    return f"login_mfa:ip:{client_ip()}"


def require_mfa_if_enrolled():
    """Refuse a sensitive operation when the caller enrolled MFA but logged in with the password only."""
    if mfa.is_enabled(g.user["user_id"]) and not g.user.get("mfa"):
        deny("This operation requires multi-factor authentication; log in again with your authenticator code")


@app.route("/users/register", methods=["POST"])
@rate_limit("register", "10/60")
def register_user():
    """User Registration.

    Creates a new account. Anyone may register a Regular User account; only a
    Security Administrator (Bearer token) may create accounts with other roles.
    Developed by: Hassane El Khatib
    """
    caller = optional_user()
    data = Validator.body()
    Validator.require(data, REGISTER_FIELDS)

    full_name = Validator.text(data["full_name"], "full_name", 2, 100)
    username = Validator.username(data["username"])
    email = Validator.email(data["email"])
    password = Validator.password(data["password"])
    department = Validator.text(data["department"], "department", 2, 100)
    role = Validator.enum(data["role"], ROLES, "role")

    if role != REGULAR and (caller is None or caller["role"] != ADMIN):
        log_event(
            caller["user_id"] if caller else None,
            "UNAUTHORIZED_ACCESS",
            f"Attempt to register '{username}' with role {role} without administrator rights",
            "Warning",
            "users",
        )
        raise ForbiddenError(f"Only a Security Administrator can create accounts with role {role}")

    if users.username_taken(username):
        raise ConflictError(f"Username '{username}' is already taken")
    if users.email_taken(email):
        raise ConflictError(f"Email '{email}' is already registered")

    user_id = users.insert({
        "full_name": full_name,
        "username": username,
        "email": email,
        "password_hash": hash_password(password),
        "department": department,
        "role": role,
        "account_status": "Active",
    })
    log_event(
        caller["user_id"] if caller else user_id,
        "USER_CREATED",
        f"User {username} (id {user_id}, {role}) registered",
        "Information",
        "users",
    )
    return success(users.get_by_id(user_id).to_dict(), "User registered successfully", 201)


@app.route("/users/login", methods=["POST"])
@rate_limit("login", "5/60", key=login_rate_key)
def login():
    """User Login.

    Verifies the username (or email) and password against the stored bcrypt hash
    and returns a JWT valid for JWT_EXPIRY_MINUTES. Inactive and suspended
    accounts are refused.
    Developed by: Hassane El Khatib
    """
    data = Validator.body()
    identifier = data.get("username") or data.get("email")
    if not identifier:
        Validator.require(data, ["username", "password"])
    Validator.require(data, ["password"])
    identifier = Validator.text(identifier, "username", 1, 120)
    password = data["password"]
    if not isinstance(password, str):
        raise ValidationError("password must be a string")

    user = users.get_by_login(identifier)
    if user is None or not check_password(password, user.password_hash):
        reason = "unknown username" if user is None else "wrong password"
        log_event(
            user.user_id if user else None,
            "LOGIN_FAILED",
            f"Failed login for '{identifier}': {reason}",
            "Warning",
            "users",
        )
        raise AuthError("Invalid username or password")

    if not user.is_active():
        log_event(
            user.user_id,
            "LOGIN_FAILED",
            f"Login refused for '{user.username}': account {user.account_status}",
            "Warning",
            "users",
        )
        raise ForbiddenError(f"Account is {user.account_status}. Contact a Security Administrator")

    if mfa.is_enabled(user.user_id):
        log_event(user.user_id, "LOGIN_MFA_REQUIRED", f"Password accepted for {user.username}; waiting for MFA code",
                  "Information", "users")
        return success(
            {"user_id": user.user_id, "username": user.username, "mfa_required": True, "expires_in_minutes": 5},
            "Password accepted. Send your 6-digit authenticator code to /users/login/mfa",
            mfa_token=create_mfa_pending_token(user.user_id, user.username),
        )

    users.touch_last_login(user.user_id)
    log_event(user.user_id, "LOGIN_SUCCESS", f"User {user.username} logged in", "Information", "users")
    token = create_token(user.user_id, user.username, user.role)
    return success(
        {
            "user_id": user.user_id,
            "username": user.username,
            "role": user.role,
            "expires_in_minutes": JWT_EXPIRY_MINUTES,
        },
        "Login successful",
        token=token,
    )


@app.route("/users/login/mfa", methods=["POST"])
@rate_limit("login_mfa", "5/60", key=mfa_rate_key)
def login_mfa():
    """Second login step for accounts with MFA.

    Body: mfa_token (from /users/login) and code (6 digits from the authenticator app).
    Returns the normal access token, marked with the claim "mfa": true.
    Developed by: Hassane El Khatib
    """
    data = Validator.body()
    Validator.require(data, ["mfa_token", "code"])
    pending = decode_token(Validator.text(data["mfa_token"], "mfa_token", 10, 2000))
    if pending.get("type") != MFA_PENDING:
        raise AuthError("mfa_token is not an MFA login token")
    user = users.get_by_id(pending["user_id"])
    record = mfa.get_by_id(pending["user_id"])
    if user is None or record is None or not record.enabled or not user.is_active():
        raise AuthError("Multi-factor authentication is not available for this account")
    step = matching_step(record.secret, str(data["code"]).strip(), record.last_used_step)
    if step is None:
        log_event(user.user_id, "MFA_FAILED", f"Wrong, expired or reused MFA code for {user.username}", "Warning",
                  "users")
        raise AuthError("Invalid or expired authenticator code")
    mfa.update(user.user_id, {"last_used_step": step})
    users.touch_last_login(user.user_id)
    log_event(user.user_id, "LOGIN_SUCCESS", f"User {user.username} logged in with MFA", "Information", "users")
    return success(
        {"user_id": user.user_id, "username": user.username, "role": user.role, "mfa": True,
         "expires_in_minutes": JWT_EXPIRY_MINUTES},
        "Login successful (multi-factor)",
        token=create_token(user.user_id, user.username, user.role, mfa=True),
    )


@app.route("/users/mfa/setup", methods=["POST"])
@require_roles(*MFA_ROLES)
def mfa_setup():
    """Start MFA enrolment for the logged-in administrator or analyst.

    Returns a new TOTP secret and its otpauth:// URI (shown only once). MFA becomes active
    after the first correct code is sent to /users/mfa/enable.
    Developed by: Hassane El Khatib
    """
    if mfa.is_enabled(g.user["user_id"]):
        raise ConflictError("MFA is already enabled for this account")
    secret = new_secret()
    mfa.start_enrolment(g.user["user_id"], secret)
    log_event(g.user["user_id"], "MFA_SETUP_STARTED", f"MFA enrolment started for {g.user['username']}",
              "Information", "users")
    return success({"secret": secret, "otpauth_uri": provisioning_uri(secret, g.user["username"]),
                    "next_step": "POST /users/mfa/enable with the current 6-digit code"},
                   "Scan the otpauth URI (or type the secret) in an authenticator app", 201)


@app.route("/users/mfa/enable", methods=["POST"])
@require_roles(*MFA_ROLES)
def mfa_enable():
    """Confirm MFA enrolment with the first code from the authenticator app.

    Developed by: Hassane El Khatib
    """
    data = Validator.body()
    Validator.require(data, ["code"])
    record = mfa.get_by_id(g.user["user_id"])
    if record is None:
        raise ValidationError("Start with POST /users/mfa/setup")
    if record.enabled:
        raise ConflictError("MFA is already enabled for this account")
    step = matching_step(record.secret, str(data["code"]).strip())
    if step is None:
        log_event(g.user["user_id"], "MFA_FAILED", f"Wrong enrolment code for {g.user['username']}", "Warning",
                  "users")
        raise ValidationError("Invalid authenticator code; check the time on your device and try again")
    mfa.enable(g.user["user_id"], step)
    log_event(g.user["user_id"], "MFA_ENABLED", f"MFA enabled for {g.user['username']}", "Warning", "users")
    return success(mfa.get_by_id(g.user["user_id"]).to_dict(),
                   "MFA enabled. Next logins and sensitive operations need an authenticator code")


@app.route("/users/mfa/status", methods=["GET"])
@require_roles(*MFA_ROLES)
def mfa_status():
    """Show whether the logged-in user has MFA and whether the current token was MFA-verified.

    Developed by: Hassane El Khatib
    """
    record = mfa.get_by_id(g.user["user_id"])
    data = record.to_dict() if record else {"user_id": g.user["user_id"], "mfa_enabled": False}
    data["token_mfa_verified"] = bool(g.user.get("mfa"))
    return success(data, "MFA status retrieved")


@app.route("/users/<int:user_id>", methods=["PUT"])
@require_roles(ADMIN, REGULAR)
def update_user(user_id):
    """Update User Information.

    Regular users may update their own full_name, email and department.
    Security Administrators may update any user, including role and account_status.
    Developed by: Hassane El Khatib
    """
    caller = g.user
    is_admin = caller["role"] == ADMIN
    if not is_admin and caller["user_id"] != user_id:
        deny("You can only update your own information")

    data = Validator.body()
    user = find_user_or_404(user_id)
    Validator.only_fields(data, ADMIN_UPDATABLE if is_admin else SELF_UPDATABLE)

    changes = {}
    if "full_name" in data:
        changes["full_name"] = Validator.text(data["full_name"], "full_name", 2, 100)
    if "email" in data:
        email = Validator.email(data["email"])
        if users.email_taken(email, exclude_id=user_id):
            raise ConflictError(f"Email '{email}' is already registered")
        changes["email"] = email
    if "department" in data:
        changes["department"] = Validator.text(data["department"], "department", 2, 100)
    if "role" in data:
        changes["role"] = Validator.enum(data["role"], ROLES, "role")
    if "account_status" in data:
        changes["account_status"] = Validator.enum(data["account_status"], ACCOUNT_STATUSES, "account_status")

    if is_admin and ("role" in changes or "account_status" in changes):
        require_mfa_if_enrolled()

    if user_id == caller["user_id"] and (
        changes.get("role", user.role) != user.role
        or changes.get("account_status", user.account_status) != user.account_status
    ):
        raise ValidationError("You cannot change your own role or account status")

    changed = {key: value for key, value in changes.items() if getattr(user, key) != value}
    if not changed:
        return success(user.to_dict(), "No changes were made")

    users.update(user_id, changed)
    summary = "; ".join(f"{key} {getattr(user, key)} -> {value}" for key, value in changed.items())
    log_event(caller["user_id"], "USER_UPDATED", f"User {user.username} (id {user_id}) updated: {summary}",
              "Information", "users")

    if "role" in changed:
        log_event(caller["user_id"], "ROLE_CHANGED",
                  f"Role of {user.username} changed from {user.role} to {changed['role']}", "Warning", "users")
        notify(user_id, "Your role was changed",
               f"Your role changed from {user.role} to {changed['role']}.", "System Notification", "Medium")
    if "account_status" in changed:
        log_event(caller["user_id"], "ACCOUNT_STATUS_CHANGED",
                  f"Account of {user.username} changed from {user.account_status} to {changed['account_status']}",
                  "Warning", "users")
        notify(user_id, "Your account status was changed",
               f"Your account status is now {changed['account_status']}.", "System Notification", "Medium")

    return success(users.get_by_id(user_id).to_dict(), "User updated successfully")


@app.route("/users/<int:user_id>", methods=["DELETE"])
@require_roles(ADMIN)
def delete_user(user_id):
    """Delete User.

    Only a Security Administrator may delete accounts, and never their own.
    Developed by: Hassane El Khatib
    """
    user = find_user_or_404(user_id)
    if user_id == g.user["user_id"]:
        raise ValidationError("You cannot delete your own account")
    require_mfa_if_enrolled()
    users.delete(user_id)
    log_event(g.user["user_id"], "USER_DELETED", f"User {user.username} (id {user_id}, {user.role}) deleted",
              "Warning", "users")
    return success(message=f"User {user.username} (id {user_id}) deleted successfully")


@app.route("/users", methods=["GET"])
@require_roles(ADMIN, AUDITOR)
def get_all_users():
    """Retrieve All Users.

    Returns every account without password hashes. Optional filters: role, account_status.
    Developed by: Hassane El Khatib
    """
    Validator.only_query(["role", "account_status"])
    filters = {}
    if "role" in request.args:
        filters["role"] = Validator.enum(request.args["role"], ROLES, "role")
    if "account_status" in request.args:
        filters["account_status"] = Validator.enum(request.args["account_status"], ACCOUNT_STATUSES,
                                                   "account_status")
    return success(users.list_public(filters), "Users retrieved successfully")


@app.route("/users/<username>", methods=["GET"])
@require_roles(ADMIN, AUDITOR, REGULAR)
def get_user_by_username(username):
    """Retrieve User By Username.

    Administrators and auditors may look up anyone; regular users only themselves.
    Developed by: Hassane El Khatib
    """
    if g.user["role"] == REGULAR and g.user["username"] != username:
        deny("You can only view your own information")
    user = users.get_by_username(username)
    if user is None:
        raise NotFoundError(f"User '{username}' not found")
    return success(user.to_dict(), "User retrieved successfully")


@app.route("/internal/users/<int:user_id>", methods=["GET"])
@require_service_or_roles(ADMIN)
def internal_get_user(user_id):
    """Internal lookup of one user's id, name, role and status for other services.

    Developed by: Hassane El Khatib
    """
    return success(find_user_or_404(user_id).to_public_dict())


@app.route("/internal/users", methods=["GET"])
@require_service_or_roles(ADMIN)
def internal_users_by_role():
    """Internal list of users, optionally filtered by role, for other services.

    Developed by: Hassane El Khatib
    """
    Validator.only_query(["role"])
    filters = {}
    if "role" in request.args:
        filters["role"] = Validator.enum(request.args["role"], ROLES, "role")
    return success([user.to_public_dict() for user in users.search(exact=filters)])


if __name__ == "__main__":
    run_service(app)
