"""
eBPF-GNN: Enterprise Authentication, Argon2id Password Security, Session Store & RBAC
=======================================================================================
Implements fail-closed authentication and role-based access control backed by SQLite:
  - Password hashing via Argon2id (argon2-cffi)
  - Server-side session persistence storing only HMAC-SHA256 hashes of session IDs
  - CSRF token generation & constant-time verification
  - Login rate limiting (per-IP sliding window) & account brute-force lockout
  - Four hierarchical RBAC roles enforced on backend handlers:
      super_admin > security_admin > security_analyst > viewer
  - Zero hardcoded default credentials: first-run setup via env vars, CLI, or one-time
    /api/auth/setup when no administrator exists yet
  - Security audit logging & login history tracking
"""

from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


VALID_ROLES = ("super_admin", "security_admin", "security_analyst", "viewer")

ROLE_LABELS = {
    "super_admin": "Super Administrator",
    "security_admin": "Security Administrator",
    "security_analyst": "Security Analyst",
    "viewer": "Read-Only Viewer",
}

ROLE_PERMISSIONS = {
    "super_admin": {
        "soc:read", "soc:simulate", "soc:ingest", "soc:triage",
        "soc:mitigate", "audit:read", "users:manage", "sessions:revoke",
    },
    "security_admin": {
        "soc:read", "soc:simulate", "soc:ingest", "soc:triage",
        "soc:mitigate", "audit:read",
    },
    "security_analyst": {
        "soc:read", "soc:simulate", "soc:ingest", "soc:triage",
    },
    "viewer": {
        "soc:read",
    },
}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

DEFAULT_AUTH_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "soc_auth.db",
)
DEFAULT_SECRET_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    ".auth_secret",
)


class AuthError(Exception):
    """Structured authentication/authorization error carrying an HTTP status code."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _utc_now() -> float:
    return time.time()


def _utc_iso(ts: Optional[float] = None) -> str:
    val = _utc_now() if ts is None else ts
    return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12:
        raise AuthError("Password must be at least 12 characters long", 400)
    if len(password) > 128:
        raise AuthError("Password cannot exceed 128 characters", 400)
    classes = sum([
        any(c.isupper() for c in password),
        any(c.islower() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes < 3:
        raise AuthError(
            "Password must include at least 3 character classes (uppercase, lowercase, digit, symbol)",
            400,
        )


def _restrict_file_permissions(path: str) -> None:
    """Restricts sensitive file permissions to owner-only on POSIX and Windows NTFS."""
    if not path or not os.path.exists(path):
        return
    if os.name == "nt":
        username = os.environ.get("USERNAME", "").strip()
        if username:
            try:
                subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{username}:(F)"],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            except Exception:
                pass
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _load_or_create_secret(secret_path: str = DEFAULT_SECRET_FILE) -> bytes:
    env_secret = os.environ.get("EBPF_GNN_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    os.makedirs(os.path.dirname(secret_path), exist_ok=True)
    if os.path.exists(secret_path):
        with open(secret_path, "rb") as f:
            raw = f.read().strip()
            if len(raw) >= 32:
                _restrict_file_permissions(secret_path)
                return raw
    generated = secrets.token_hex(32).encode("utf-8")
    with open(secret_path, "wb") as f:
        f.write(generated)
    _restrict_file_permissions(secret_path)
    return generated


class AuthManager:
    """Thread-safe SQLite-backed authentication, Argon2id hashing, sessions, & RBAC store."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        secret_key: Optional[bytes] = None,
        session_ttl_seconds: Optional[int] = None,
        max_failed_attempts: int = 5,
        lockout_seconds: int = 900,
        login_rate_window_s: int = 60,
        login_rate_max: int = 12,
    ):
        self.db_path = db_path or os.environ.get("EBPF_GNN_AUTH_DB", DEFAULT_AUTH_DB_PATH)
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._secret = secret_key or _load_or_create_secret()
        ttl_env = os.environ.get("EBPF_GNN_SESSION_TTL_SECONDS")
        self.session_ttl_seconds = int(session_ttl_seconds or (ttl_env if ttl_env else 3600))
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = min(lockout_seconds, 300)
        self.login_rate_window_s = login_rate_window_s
        self.login_rate_max = login_rate_max
        self._login_attempts: Dict[str, Deque[float]] = {}
        self._ip_account_failures: Dict[Tuple[str, str], Tuple[int, float]] = {}
        self._reset_requests: Dict[str, Deque[float]] = {}
        self._lock = threading.RLock()
        self._ph = PasswordHasher(
            time_cost=3,
            memory_cost=65536,
            parallelism=2,
            hash_len=32,
            salt_len=16,
            type=Argon2Type.ID,
        )
        self._dummy_hash = self._ph.hash("DummyConstantTimePlaceholder#2026!")
        self._init_schema()
        _restrict_file_permissions(self.db_path)
        self._bootstrap_from_env_if_empty()

    @contextmanager
    def _db(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except AuthError:
            conn.commit()
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._db() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    full_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    last_login_at REAL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT NOT NULL UNIQUE,
                    csrf_token TEXT NOT NULL,
                    ip_address TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS password_resets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    actor_user_id INTEGER,
                    actor_username TEXT NOT NULL,
                    actor_role TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    ip_address TEXT NOT NULL DEFAULT '',
                    details TEXT NOT NULL DEFAULT ''
                );
            """)

    def _hash_token(self, raw_token: str) -> str:
        return hmac.new(self._secret, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()

    def _log_audit(
        self,
        conn: sqlite3.Connection,
        actor_username: str,
        action: str,
        status: str,
        actor_user_id: Optional[int] = None,
        actor_role: str = "",
        target: str = "",
        ip_address: str = "",
        details: str = "",
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp_utc, actor_user_id, actor_username, actor_role, action, target, status, ip_address, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (_utc_iso(), actor_user_id, actor_username, actor_role, action, target, status, ip_address, details),
        )

    def log_security_event(
        self,
        actor_username: str,
        action: str,
        status: str,
        actor_user_id: Optional[int] = None,
        actor_role: str = "",
        target: str = "",
        ip_address: str = "",
        details: str = "",
    ) -> None:
        with self._lock, self._db() as conn:
            self._log_audit(
                conn,
                actor_username=actor_username,
                action=action,
                status=status,
                actor_user_id=actor_user_id,
                actor_role=actor_role,
                target=target,
                ip_address=ip_address,
                details=details,
            )

    def _bootstrap_from_env_if_empty(self) -> None:
        """
        Supports secure headless first-run admin provisioning solely through environment variables.
        Never falls back to any hardcoded password.
        """
        env_user = os.environ.get("EBPF_GNN_ADMIN_USERNAME", "").strip()
        env_email = os.environ.get("EBPF_GNN_ADMIN_EMAIL", "").strip()
        env_pw = os.environ.get("EBPF_GNN_ADMIN_PASSWORD", "")
        if not (env_user and env_email and env_pw):
            return
        with self._lock:
            if not self.needs_initial_setup():
                return
            self.bootstrap_initial_admin(
                username=env_user,
                email=env_email,
                full_name=os.environ.get("EBPF_GNN_ADMIN_NAME", "Platform Super Administrator"),
                password=env_pw,
                ip_address="env-bootstrap",
            )

    def needs_initial_setup(self) -> bool:
        with self._lock, self._db() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            return cnt == 0

    def bootstrap_initial_admin(
        self,
        username: str,
        email: str,
        password: str,
        full_name: str = "Platform Super Administrator",
        ip_address: str = "",
    ) -> Dict[str, Any]:
        """Creates the first Super Administrator when zero accounts exist. Permanently locks afterward."""
        with self._lock:
            if not self.needs_initial_setup():
                raise AuthError("Initial administrator setup is already completed", 403)
            user = self._create_user_internal(
                username=username,
                email=email,
                full_name=full_name,
                role="super_admin",
                password=password,
                actor_username="SYSTEM_BOOTSTRAP",
                actor_role="system",
                ip_address=ip_address,
            )
            return user

    def _validate_identity(self, username: str, email: str, role: str) -> None:
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            raise AuthError("Username must be 3-32 chars (letters, numbers, _, ., -)", 400)
        if not isinstance(email, str) or not EMAIL_RE.match(email):
            raise AuthError("Valid email address is required", 400)
        if role not in VALID_ROLES:
            raise AuthError(f"Role must be one of: {', '.join(VALID_ROLES)}", 400)

    def _create_user_internal(
        self,
        username: str,
        email: str,
        full_name: str,
        role: str,
        password: str,
        actor_username: str,
        actor_role: str,
        actor_user_id: Optional[int] = None,
        ip_address: str = "",
    ) -> Dict[str, Any]:
        username = username.strip()
        email = email.strip().lower()
        full_name = str(full_name or username).strip()[:80]
        self._validate_identity(username, email, role)
        validate_password_strength(password)
        pw_hash = self._ph.hash(password)
        now = _utc_now()
        try:
            with self._db() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, email, full_name, role, password_hash, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (username, email, full_name, role, pw_hash, now, now),
                )
                uid = int(cur.lastrowid)
                self._log_audit(
                    conn,
                    actor_user_id=actor_user_id,
                    actor_username=actor_username,
                    actor_role=actor_role,
                    action="USER_CREATED",
                    target=f"user:{username}",
                    status="SUCCESS",
                    ip_address=ip_address,
                    details=f"role={role}",
                )
        except sqlite3.IntegrityError as exc:
            raise AuthError("Username or email already exists", 409) from exc
        return self.get_user_by_id(uid)

    def create_user(
        self,
        actor: Dict[str, Any],
        username: str,
        email: str,
        password: str,
        role: str = "viewer",
        full_name: str = "",
        ip_address: str = "",
    ) -> Dict[str, Any]:
        self.require_permission(actor, "users:manage")
        with self._lock:
            return self._create_user_internal(
                username=username,
                email=email,
                full_name=full_name,
                role=role,
                password=password,
                actor_user_id=actor["id"],
                actor_username=actor["username"],
                actor_role=actor["role"],
                ip_address=ip_address,
            )

    def _serialize_user(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": int(row["id"]),
            "username": row["username"],
            "email": row["email"],
            "full_name": row["full_name"],
            "role": row["role"],
            "role_label": ROLE_LABELS.get(row["role"], row["role"]),
            "permissions": sorted(ROLE_PERMISSIONS.get(row["role"], set())),
            "is_active": bool(row["is_active"]),
            "failed_attempts": int(row["failed_attempts"]),
            "is_locked": bool(row["locked_until"] and row["locked_until"] > _utc_now()),
            "created_at_utc": _utc_iso(row["created_at"]),
            "updated_at_utc": _utc_iso(row["updated_at"]),
            "last_login_utc": _utc_iso(row["last_login_at"]) if row["last_login_at"] else None,
        }

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock, self._db() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._serialize_user(row) if row else None

    def _check_login_rate_limit(self, client_ip: str) -> None:
        limit = int(os.environ.get("EBPF_GNN_LOGIN_RATE_LIMIT", str(self.login_rate_max)))
        if limit <= 0:
            return
        now = time.monotonic()
        cutoff = now - self.login_rate_window_s
        if len(self._login_attempts) > 4096:
            stale = [ip for ip, b in self._login_attempts.items() if not b or b[-1] < cutoff]
            for ip in stale:
                self._login_attempts.pop(ip, None)
        q = self._login_attempts.setdefault(client_ip, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            raise AuthError("Too many authentication attempts. Try again later.", 429)
        q.append(now)

    def _dummy_verify(self, password: str) -> None:
        """Runs constant-cost Argon2id verification to prevent account-existence timing leaks."""
        try:
            self._ph.verify(self._dummy_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            pass

    def authenticate(
        self,
        identifier: str,
        password: str,
        ip_address: str = "",
        user_agent: str = "",
    ) -> Tuple[Dict[str, Any], str, str, int]:
        """
        Authenticates username or email + password against Argon2id hash.
        Returns (user_dict, raw_session_token, csrf_token, ttl_seconds).
        Uses constant-time dummy verification and uniform 401 errors externally,
        with per-(IP, account) bounded throttling to prevent lockout DoS.
        """
        ident = str(identifier or "").strip()
        if not ident or not isinstance(password, str) or not password:
            raise AuthError("Username/email and password are required", 400)

        ip_key = ip_address or "unknown"
        pair_key = (ip_key, ident.lower())

        with self._lock:
            self._check_login_rate_limit(ip_key)
            now = _utc_now()
            if len(self._ip_account_failures) > 4096:
                expired_pairs = [k for k, (_, lu) in self._ip_account_failures.items() if lu and lu < now - 600]
                for k in expired_pairs:
                    self._ip_account_failures.pop(k, None)

            with self._db() as conn:
                row = conn.execute(
                    "SELECT * FROM users WHERE username = ? OR email = ?",
                    (ident, ident.lower()),
                ).fetchone()

                if row is None:
                    self._dummy_verify(password)
                    self._log_audit(conn, ident, "LOGIN_FAILED", "FAILURE", ip_address=ip_address, details="unknown_account")
                    raise AuthError("Invalid username/email or password", 401)

                if not bool(row["is_active"]):
                    self._dummy_verify(password)
                    self._log_audit(
                        conn, row["username"], "LOGIN_FAILED", "DENIED",
                        actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address, details="account_inactive",
                    )
                    raise AuthError("Invalid username/email or password", 401)

                pair_fails, pair_locked_until = self._ip_account_failures.get(pair_key, (0, 0.0))
                if pair_locked_until > now:
                    self._dummy_verify(password)
                    rem = int(pair_locked_until - now)
                    self._log_audit(
                        conn, row["username"], "LOGIN_LOCKED", "DENIED",
                        actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
                        details=f"ip_account_throttled_remaining_s={rem}",
                    )
                    raise AuthError("Invalid username/email or password", 401)

                verified = False
                try:
                    verified = self._ph.verify(row["password_hash"], password)
                except (VerifyMismatchError, VerificationError, InvalidHashError):
                    verified = False

                if not verified:
                    new_pair_fails = pair_fails + 1
                    locked_until = 0.0
                    if new_pair_fails >= self.max_failed_attempts:
                        tier = min(new_pair_fails - self.max_failed_attempts, 3)
                        locked_until = now + min(self.lockout_seconds, 30 * (2 ** tier))
                    self._ip_account_failures[pair_key] = (new_pair_fails, locked_until)
                    fails = int(row["failed_attempts"]) + 1
                    conn.execute(
                        "UPDATE users SET failed_attempts = ?, updated_at = ? WHERE id = ?",
                        (fails, now, row["id"]),
                    )
                    self._log_audit(
                        conn, row["username"], "LOGIN_FAILED", "FAILURE",
                        actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
                        details=f"pair_failed_attempts={new_pair_fails},ip_locked={locked_until > 0}",
                    )
                    raise AuthError("Invalid username/email or password", 401)

                self._ip_account_failures.pop(pair_key, None)

                new_hash = row["password_hash"]
                if self._ph.check_needs_rehash(new_hash):
                    new_hash = self._ph.hash(password)

                conn.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = 0, password_hash = ?, last_login_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_hash, now, now, row["id"]),
                )

                raw_session = secrets.token_urlsafe(32)
                csrf_token = secrets.token_urlsafe(24)
                token_hash = self._hash_token(raw_session)
                expires_at = now + self.session_ttl_seconds
                conn.execute(
                    """
                    INSERT INTO sessions (user_id, token_hash, csrf_token, ip_address, user_agent, created_at, last_seen_at, expires_at, revoked)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (row["id"], token_hash, csrf_token, ip_address, str(user_agent)[:180], now, now, expires_at),
                )
                self._log_audit(
                    conn, row["username"], "LOGIN_SUCCESS", "SUCCESS",
                    actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
                    details=f"session_ttl={self.session_ttl_seconds}s",
                )
                updated_row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
                return self._serialize_user(updated_row), raw_session, csrf_token, self.session_ttl_seconds

    def validate_session(self, raw_session_token: str) -> Optional[Dict[str, Any]]:
        if not raw_session_token:
            return None
        token_hash = self._hash_token(raw_session_token)
        now = _utc_now()
        with self._lock, self._db() as conn:
            row = conn.execute(
                """
                SELECT s.id AS sess_id, s.csrf_token, s.expires_at, s.revoked, u.*
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None or bool(row["revoked"]) or not bool(row["is_active"]):
                return None
            if float(row["expires_at"]) <= now:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (row["sess_id"],))
                self._log_audit(
                    conn, row["username"], "SESSION_EXPIRED", "INFO",
                    actor_user_id=row["id"], actor_role=row["role"], details=f"session_id={row['sess_id']}",
                )
                return None
            conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now, row["sess_id"]))
            user = self._serialize_user(row)
            user["session_id"] = int(row["sess_id"])
            user["csrf_token"] = row["csrf_token"]
            user["session_expires_utc"] = _utc_iso(float(row["expires_at"]))
            return user

    def logout(self, raw_session_token: str, ip_address: str = "") -> None:
        if not raw_session_token:
            return
        token_hash = self._hash_token(raw_session_token)
        with self._lock, self._db() as conn:
            row = conn.execute(
                """
                SELECT s.id, u.id AS uid, u.username, u.role
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (row["id"],))
                self._log_audit(
                    conn, row["username"], "LOGOUT", "SUCCESS",
                    actor_user_id=row["uid"], actor_role=row["role"], ip_address=ip_address,
                )

    def require_permission(self, user: Optional[Dict[str, Any]], permission: str) -> None:
        if user is None:
            raise AuthError("Authentication required", 401)
        perms = ROLE_PERMISSIONS.get(user.get("role", ""), set())
        if permission not in perms:
            self.log_security_event(
                actor_username=user.get("username", "unknown"),
                actor_user_id=user.get("id"),
                actor_role=user.get("role", ""),
                action="RBAC_DENIED",
                status="DENIED",
                target=permission,
                details=f"role={user.get('role')} lacks {permission}",
            )
            raise AuthError(f"Forbidden: role '{user.get('role')}' lacks permission '{permission}'", 403)

    def change_own_password(
        self,
        user: Dict[str, Any],
        current_password: str,
        new_password: str,
        keep_session_id: Optional[int] = None,
        ip_address: str = "",
    ) -> None:
        validate_password_strength(new_password)
        with self._lock, self._db() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
            if row is None:
                raise AuthError("User not found", 404)
            try:
                self._ph.verify(row["password_hash"], current_password)
            except (VerifyMismatchError, VerificationError, InvalidHashError) as exc:
                self._log_audit(
                    conn, row["username"], "PASSWORD_CHANGE_FAILED", "FAILURE",
                    actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
                )
                raise AuthError("Current password is incorrect", 401) from exc

            new_hash = self._ph.hash(new_password)
            now = _utc_now()
            conn.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (new_hash, now, row["id"]))
            if keep_session_id is not None:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?", (row["id"], keep_session_id))
            else:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["id"],))
            self._log_audit(
                conn, row["username"], "PASSWORD_CHANGED", "SUCCESS",
                actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
            )

    def _check_reset_rate_limit(self, client_ip: str) -> None:
        limit = int(os.environ.get("EBPF_GNN_RESET_RATE_LIMIT", "5"))
        if limit <= 0:
            return
        now = time.monotonic()
        cutoff = now - 300.0
        if len(self._reset_requests) > 4096:
            stale = [ip for ip, b in self._reset_requests.items() if not b or b[-1] < cutoff]
            for ip in stale:
                self._reset_requests.pop(ip, None)
        q = self._reset_requests.setdefault(client_ip or "unknown", deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            raise AuthError("Too many password reset requests. Try again later.", 429)
        q.append(now)

    def create_password_reset_token(
        self,
        target_username_or_email: str,
        actor: Optional[Dict[str, Any]] = None,
        ip_address: str = "",
        ttl_seconds: int = 900,
    ) -> Optional[str]:
        """
        Generates a 15-minute one-time password reset token stored hashed in SQLite.
        Only returns the raw token when initiated by an authorized Super Administrator.
        Unauthenticated requests are rate-limited per IP and invalidate older unused tokens.
        """
        ident = str(target_username_or_email or "").strip()
        with self._lock:
            if actor is None:
                self._check_reset_rate_limit(ip_address or "unknown")
            if not ident:
                return None
            with self._db() as conn:
                now = _utc_now()
                conn.execute("DELETE FROM password_resets WHERE expires_at < ? OR used = 1", (now,))
                row = conn.execute(
                    "SELECT * FROM users WHERE username = ? OR email = ?",
                    (ident, ident.lower()),
                ).fetchone()
                if row is None or not bool(row["is_active"]):
                    return None
                conn.execute("DELETE FROM password_resets WHERE user_id = ? AND used = 0", (row["id"],))
                raw_tok = secrets.token_urlsafe(24)
                tok_hash = self._hash_token(raw_tok)
                conn.execute(
                    "INSERT INTO password_resets (user_id, token_hash, created_at, expires_at, used) VALUES (?, ?, ?, ?, 0)",
                    (row["id"], tok_hash, now, now + ttl_seconds),
                )
                self._log_audit(
                    conn,
                    actor["username"] if actor else row["username"],
                    "PASSWORD_RESET_ISSUED",
                    "SUCCESS",
                    actor_user_id=actor["id"] if actor else row["id"],
                    actor_role=actor["role"] if actor else row["role"],
                    target=f"user:{row['username']}",
                    ip_address=ip_address,
                )
                return raw_tok if (actor and actor.get("role") == "super_admin") else None

    def confirm_password_reset(self, raw_token: str, new_password: str, ip_address: str = "") -> str:
        if not raw_token:
            raise AuthError("Reset token is required", 400)
        validate_password_strength(new_password)
        tok_hash = self._hash_token(raw_token.strip())
        now = _utc_now()
        with self._lock, self._db() as conn:
            row = conn.execute(
                """
                SELECT r.id AS reset_id, r.used, r.expires_at, u.*
                FROM password_resets r JOIN users u ON u.id = r.user_id
                WHERE r.token_hash = ?
                """,
                (tok_hash,),
            ).fetchone()
            if row is None or bool(row["used"]) or float(row["expires_at"]) <= now:
                raise AuthError("Invalid or expired password reset token", 400)
            new_hash = self._ph.hash(new_password)
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?",
                (new_hash, now, row["id"]),
            )
            conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["reset_id"],))
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["id"],))
            self._log_audit(
                conn, row["username"], "PASSWORD_RESET", "SUCCESS",
                actor_user_id=row["id"], actor_role=row["role"], ip_address=ip_address,
            )
            return row["username"]

    def _active_super_admin_count(self, conn: sqlite3.Connection, exclude_user_id: Optional[int] = None) -> int:
        if exclude_user_id is None:
            return int(conn.execute("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND is_active = 1").fetchone()[0])
        return int(conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND is_active = 1 AND id != ?",
            (exclude_user_id,),
        ).fetchone()[0])

    def update_user(
        self,
        actor: Dict[str, Any],
        target_user_id: int,
        role: Optional[str] = None,
        full_name: Optional[str] = None,
        email: Optional[str] = None,
        is_active: Optional[bool] = None,
        ip_address: str = "",
    ) -> Dict[str, Any]:
        self.require_permission(actor, "users:manage")
        with self._lock, self._db() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
            if row is None:
                raise AuthError("User not found", 404)

            new_role = role if role is not None else row["role"]
            if new_role not in VALID_ROLES:
                raise AuthError(f"Invalid role '{new_role}'", 400)
            new_active = bool(is_active) if is_active is not None else bool(row["is_active"])
            new_full = str(full_name).strip()[:80] if full_name is not None else row["full_name"]
            new_email = str(email).strip().lower() if email is not None else row["email"]
            if not EMAIL_RE.match(new_email):
                raise AuthError("Valid email address is required", 400)

            # Prevent removing or disabling the last active Super Administrator
            if row["role"] == "super_admin" and (new_role != "super_admin" or not new_active):
                if self._active_super_admin_count(conn, exclude_user_id=target_user_id) == 0:
                    raise AuthError("Cannot demote or deactivate the last active Super Administrator", 409)

            now = _utc_now()
            try:
                conn.execute(
                    "UPDATE users SET role = ?, full_name = ?, email = ?, is_active = ?, updated_at = ? WHERE id = ?",
                    (new_role, new_full, new_email, int(new_active), now, target_user_id),
                )
            except sqlite3.IntegrityError as exc:
                raise AuthError("Email already belongs to another account", 409) from exc

            if not new_active or new_role != row["role"]:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (target_user_id,))

            action_name = "USER_DEACTIVATED" if (row["is_active"] and not new_active) else "USER_UPDATED"
            self._log_audit(
                conn, actor["username"], action_name, "SUCCESS",
                actor_user_id=actor["id"], actor_role=actor["role"], target=f"user:{row['username']}",
                ip_address=ip_address, details=f"role={new_role},active={new_active}",
            )
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
            return self._serialize_user(updated)

    def revoke_user_sessions(
        self,
        actor: Dict[str, Any],
        target_user_id: int,
        ip_address: str = "",
    ) -> int:
        self.require_permission(actor, "sessions:revoke")
        with self._lock, self._db() as conn:
            row = conn.execute("SELECT username FROM users WHERE id = ?", (target_user_id,)).fetchone()
            if row is None:
                raise AuthError("User not found", 404)
            cur = conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (target_user_id,))
            revoked_count = int(cur.rowcount)
            self._log_audit(
                conn, actor["username"], "SESSIONS_REVOKED", "SUCCESS",
                actor_user_id=actor["id"], actor_role=actor["role"], target=f"user:{row['username']}",
                ip_address=ip_address, details=f"revoked_count={revoked_count}",
            )
            return revoked_count

    def list_users(self, actor: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.require_permission(actor, "users:manage")
        with self._lock, self._db() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
            return [self._serialize_user(r) for r in rows]

    def list_active_sessions(self, actor: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.require_permission(actor, "users:manage")
        now = _utc_now()
        with self._lock, self._db() as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.user_id, u.username, u.role, s.ip_address, s.user_agent, s.created_at, s.last_seen_at, s.expires_at
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.revoked = 0 AND s.expires_at > ?
                ORDER BY s.last_seen_at DESC
                """,
                (now,),
            ).fetchall()
            return [
                {
                    "session_id": int(r["id"]),
                    "user_id": int(r["user_id"]),
                    "username": r["username"],
                    "role": r["role"],
                    "ip_address": r["ip_address"],
                    "user_agent": r["user_agent"],
                    "created_at_utc": _utc_iso(r["created_at"]),
                    "last_seen_utc": _utc_iso(r["last_seen_at"]),
                    "expires_at_utc": _utc_iso(r["expires_at"]),
                }
                for r in rows
            ]

    def list_audit_logs(self, actor: Dict[str, Any], limit: int = 100) -> List[Dict[str, Any]]:
        self.require_permission(actor, "audit:read")
        with self._lock, self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (min(max(1, int(limit)), 500),),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "timestamp_utc": r["timestamp_utc"],
                    "actor_user_id": r["actor_user_id"],
                    "actor_username": r["actor_username"],
                    "actor_role": r["actor_role"],
                    "action": r["action"],
                    "target": r["target"],
                    "status": r["status"],
                    "ip_address": r["ip_address"],
                    "details": r["details"],
                }
                for r in rows
            ]

    def list_login_history(self, actor: Dict[str, Any], limit: int = 100) -> List[Dict[str, Any]]:
        self.require_permission(actor, "audit:read")
        with self._lock, self._db() as conn:
            rows = conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE action IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_LOCKED', 'LOGOUT', 'SESSION_EXPIRED')
                ORDER BY id DESC LIMIT ?
                """,
                (min(max(1, int(limit)), 500),),
            ).fetchall()
            return [dict(r) for r in rows]
