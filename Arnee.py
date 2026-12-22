import os
import re
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, Response, abort, flash, redirect, render_template_string, request, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-secret-key-change-in-production-32chars-minimum"
DB_URL = os.environ.get("DATABASE_URL", "sqlite:///arnee.db")
if DB_URL.startswith("postgres://"):
    DB_URL = DB_URL.replace("postgres://", "postgresql://", 1)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SQLALCHEMY_DATABASE_URI=DB_URL,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Требуется вход"


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ============================================================
# МОДЕЛИ И РОЛИ
# ============================================================

class Role:
    USER = 0
    MANAGER = 1
    ADMIN = 2
    OWNER = 3

    NAMES = {
        0: "Пользователь",
        1: "Менеджер",
        2: "Администратор",
        3: "Владелец",
    }
    COLORS = {
        0: "#9ca3af",
        1: "#22c55e",
        2: "#3b82f6",
        3: "#f59e0b",
    }
    ICONS = {
        0: "👤",
        1: "🧑‍💼",
        2: "🛡️",
        3: "👑",
    }
    PERMISSIONS = {
        0: [
            "Просмотр публичных разделов",
            "Поиск по сайту",
            "Личный кабинет",
        ],
        1: [
            "Раздел «Базы данных»",
            "Расширенная информация о Web-Кодинге",
        ],
        2: [
            "Разделы «Безопасность» и «DevOps»",
            "Управление пользователями",
            "Назначение ролей",
        ],
        3: [
            "Панель владельца",
            "Полный контроль над системой",
        ],
    }


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Integer, default=Role.USER, nullable=False)
    is_active_flag = db.Column("is_active", db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)
    last_login = db.Column(db.DateTime)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_active(self):
        return self.is_active_flag

    def has_role(self, required):
        return self.role >= required

    @property
    def is_admin(self):
        return self.role >= Role.ADMIN

    @property
    def is_owner(self):
        return self.role == Role.OWNER

    @property
    def role_name(self):
        return Role.NAMES.get(self.role, "Гость")

    @property
    def role_color(self):
        return Role.COLORS.get(self.role, "#9ca3af")

    @property
    def role_icon(self):
        return Role.ICONS.get(self.role, "❔")

    @property
    def display_name(self):
        return f"{self.role_name}, {self.username}"

    @property
    def registration_number(self):
        return f"#{self.id:06d}"

    @property
    def permissions(self):
        result = []
        for r in range(Role.USER, self.role + 1):
            result.extend(Role.PERMISSIONS.get(r, []))
        return result


class Section(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(80), unique=True, nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    subtitle = db.Column(db.String(200), default="")
    content = db.Column(db.Text, nullable=False)
    icon = db.Column(db.String(10), default="📄")
    order = db.Column(db.Integer, default=0)
    min_role = db.Column(db.Integer, default=Role.USER, nullable=False)
    views = db.Column(db.Integer, default=0)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ============================================================
# БЕЗОПАСНОСТЬ
# ============================================================

@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    return resp


def can_access(section):
    if section.min_role == Role.USER:
        return True
    return current_user.is_authenticated and current_user.has_role(section.min_role)


def role_required(min_role):
    def decorator(f):
        @wraps(f)
        @login_required
        def wrapper(*args, **kwargs):
            if not current_user.has_role(min_role):
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ============================================================
# ВСТРОЕННЫЙ CSS (маршрут /static/style.css)
# ============================================================

CSS_CONTENT = """
:root {
  --bg-0: #050507;
  --bg-1: #0a0b0f;
  --bg-2: #0f1116;
  --blue: #3b82f6;
  --blue-400: #60a5fa;
  --blue-600: #2563eb;
  --blue-dark: #1e3a8a;
  --text-1: #f5f6f8;
  --text-2: #a8acb8;
  --text-3: #6c7080;
  --border: rgba(255, 255, 255, 0.08);
  --border-2: rgba(255, 255, 255, 0.12);
  --border-hover: rgba(255, 255, 255, 0.2);
  --gray: #4b5563;
  --green: #22c55e;
  --red: #ef4444;
  --amber: #f59e0b;
  --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
  --font: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, Consolas, monospace;
}

[data-theme="light"] {
  --bg-0: #ffffff;
  --bg-1: #f8f9fb;
  --bg-2: #f1f3f7;
  --text-1: #0a0b0f;
  --text-2: #4b5060;
  --text-3: #8b90a0;
  --border: rgba(0, 0, 0, 0.07);
  --border-2: rgba(0, 0, 0, 0.12);
  --border-hover: rgba(0, 0, 0, 0.22);
}

* { margin: 0; padding: 0; box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  background: var(--bg-0);
  color: var(--text-1);
  font-family: var(--font);
  font-size: 15px;
  line-height: 1.55;
  min-height: 100vh;
  -webkit-font-smoothing: antialiased;
  transition: background-color 0.35s var(--ease), color 0.35s var(--ease);
}
body::before {
  content: "";
  position: fixed;
  inset: -50%;
  z-index: -1;
  pointer-events: none;
  background:
    radial-gradient(circle at 25% 20%, rgba(59,130,246,.18), transparent 45%),
    radial-gradient(circle at 75% 80%, rgba(30,58,138,.22), transparent 45%);
  animation: bgMove 22s ease-in-out infinite alternate;
}
[data-theme="light"] body::before { opacity: 0.25; }
@keyframes bgMove {
  0% { transform: translate(0, 0); }
  100% { transform: translate(-4%, -4%); }
}
a { color: var(--blue-400); text-decoration: none; }
a:hover { color: var(--blue); }

/* TOPBAR */
.topbar {
  position: sticky;
  top: 0;
  z-index: 100;
  display: flex;
  align-items: center;
  gap: 16px;
  min-height: 64px;
  padding: 8px 24px;
  background: rgba(5, 5, 7, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
[data-theme="light"] .topbar { background: rgba(255, 255, 255, 0.8); }
.topbar-left { display: flex; align-items: center; gap: 12px; }

/* Название справа сверху */
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-left: auto;
  color: var(--text-1);
  font-weight: 700;
  font-size: 18px;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
.logo-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--blue);
  box-shadow: 0 0 12px var(--blue), 0 0 24px rgba(59,130,246,.5);
  animation: pulseDot 2.2s var(--ease) infinite;
}
@keyframes pulseDot {
  0%, 100% { transform: scale(1); opacity: 1; }
  50% { transform: scale(1.35); opacity: 0.65; }
}

.search-form { display: flex; max-width: 360px; width: 100%; }
.search-form input {
  flex: 1;
  padding: 9px 14px;
  background: rgba(255,255,255,.04);
  border: 1px solid var(--border-2);
  border-right: 0;
  border-radius: 10px 0 0 10px;
  color: var(--text-1);
  font-size: 14px;
  font-family: inherit;
}
[data-theme="light"] .search-form input { background: rgba(0,0,0,.03); }
.search-form input:focus {
  outline: none;
  border-color: var(--blue);
  box-shadow: 0 0 0 3px rgba(59,130,246,.15);
}
.search-form button {
  padding: 0 15px;
  background: var(--blue);
  border: 0;
  border-radius: 0 10px 10px 0;
  color: #fff;
  cursor: pointer;
  font-size: 14px;
}
.search-form.big { max-width: none; margin: 18px 0 24px; }
.search-form.big input { padding: 12px 16px; font-size: 15px; border-radius: 10px 0 0 10px; }

.user-info { display: flex; align-items: center; gap: 8px; }
.profile-link {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 10px 4px 4px;
  border-radius: 999px;
  background: rgba(255,255,255,.04);
  border: 1px solid var(--border-2);
  transition: all .25s var(--ease);
}
[data-theme="light"] .profile-link { background: rgba(0,0,0,.03); }
.profile-link:hover {
  background: rgba(255,255,255,.08);
  transform: translateY(-1px);
}
.avatar-mini {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  font-weight: 700;
  font-size: 12px;
}
.profile-display { font-size: 13px; font-weight: 500; white-space: nowrap; }

.theme-toggle {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid var(--border-2);
  background: rgba(255,255,255,.04);
  color: var(--text-2);
  cursor: pointer;
  transition: all .25s var(--ease);
}
[data-theme="light"] .theme-toggle { background: rgba(0,0,0,.03); }
.theme-toggle:hover {
  background: rgba(255,255,255,.1);
  color: var(--text-1);
  transform: translateY(-1px);
}

/* BUTTONS */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 8px 16px;
  border-radius: 10px;
  border: 1px solid transparent;
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  line-height: 1;
  cursor: pointer;
  transition: all .25s var(--ease);
  white-space: nowrap;
}
.btn:active { transform: scale(0.97); }
.btn-primary {
  background: var(--blue);
  color: #fff;
  box-shadow: 0 4px 14px rgba(59,130,246,.4);
}
.btn-primary:hover {
  background: var(--blue-600);
  color: #fff;
  box-shadow: 0 6px 20px rgba(59,130,246,.6);
  transform: translateY(-1px);
}
.btn-outline {
  background: rgba(255,255,255,.03);
  color: var(--text-1);
  border-color: var(--border-2);
}
[data-theme="light"] .btn-outline { background: rgba(0,0,0,.03); }
.btn-outline:hover {
  background: rgba(255,255,255,.08);
  border-color: var(--border-hover);
  transform: translateY(-1px);
}
.btn-full { width: 100%; padding: 12px; }

/* LAYOUT + SIDEBAR */
.layout { display: flex; min-height: calc(100vh - 64px); }
.sidebar {
  width: 260px;
  padding: 16px 10px;
  background: rgba(10, 11, 15, 0.55);
  border-right: 1px solid var(--border);
  flex-shrink: 0;
}
[data-theme="light"] .sidebar { background: rgba(248, 249, 251, 0.7); }
.sidebar nav {
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.nav-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  color: var(--text-2);
  border-radius: 10px;
  font-size: 14px;
  font-weight: 500;
  transition: all .25s var(--ease);
  border: 1px solid transparent;
  animation: navSlide .35s var(--ease) both;
}
@keyframes navSlide {
  from { opacity: 0; transform: translateX(-12px); }
  to { opacity: 1; transform: translateX(0); }
}
.nav-item:nth-child(1) { animation-delay: .03s; }
.nav-item:nth-child(2) { animation-delay: .06s; }
.nav-item:nth-child(3) { animation-delay: .09s; }
.nav-item:nth-child(4) { animation-delay: .12s; }
.nav-item:nth-child(5) { animation-delay: .15s; }
.nav-item:nth-child(6) { animation-delay: .18s; }
.nav-item:nth-child(7) { animation-delay: .21s; }
.nav-item:nth-child(8) { animation-delay: .24s; }
.nav-item:nth-child(9) { animation-delay: .27s; }
.nav-item:hover {
  color: var(--text-1);
  background: rgba(255,255,255,.04);
}
[data-theme="light"] .nav-item:hover { background: rgba(0,0,0,.04); }
/* Активный (открытый) раздел — СЕРЫЙ */
.nav-item.active {
  background: var(--gray);
  color: #fff;
  border-color: var(--blue);
  box-shadow: 0 0 20px rgba(59,130,246,.3);
}
.nav-icon { font-size: 16px; width: 20px; text-align: center; }
.lock { margin-left: auto; font-size: 10px; opacity: .65; }
.burger {
  display: none;
  width: 100%;
  padding: 10px 12px;
  margin-bottom: 8px;
  background: rgba(255,255,255,.04);
  color: var(--text-1);
  border: 1px solid var(--border-2);
  border-radius: 10px;
  cursor: pointer;
  text-align: left;
  font-size: 14px;
}

/* CONTENT */
.content { flex: 1; padding: 36px 48px; min-width: 0; }
.content-card {
  background: rgba(15, 17, 22, 0.55);
  backdrop-filter: blur(16px);
  -webkit-backdrop-filter: blur(16px);
  border: 1px solid var(--border-2);
  border-radius: 20px;
  padding: 32px 40px;
  max-width: 900px;
  width: 100%;
  box-shadow: 0 4px 16px rgba(0,0,0,.4);
  transition: transform .35s var(--ease), box-shadow .35s var(--ease), border-color .35s var(--ease);
}
[data-theme="light"] .content-card,
[data-theme="light"] .auth-card { background: rgba(255, 255, 255, 0.72); }
.content-card:hover {
  border-color: var(--border-hover);
  box-shadow: 0 20px 60px rgba(0,0,0,.5), 0 8px 32px rgba(59,130,246,.2);
}
.page-head {
  border-bottom: 1px solid var(--border);
  padding-bottom: 20px;
  margin-bottom: 24px;
}
.animated-title {
  font-size: 28px;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.2;
  margin-bottom: 6px;
  background: linear-gradient(90deg, var(--text-1), var(--blue-400), var(--text-1));
  background-size: 300% 100%;
  -webkit-background-clip: text;
  background-clip: text;
  -webkit-text-fill-color: transparent;
  animation: gradientShift 8s ease-in-out infinite;
}
@keyframes gradientShift {
  0%, 100% { background-position: 0% 50%; }
  50% { background-position: 100% 50%; }
}
.subtitle { color: var(--text-2); font-size: 14px; }
.meta { display: flex; gap: 16px; margin-top: 12px; font-size: 12px; color: var(--text-3); }

/* PROSE */
.prose { color: var(--text-2); font-size: 15px; line-height: 1.7; }
.prose > *:first-child { margin-top: 0; }
.prose h1, .prose h2, .prose h3 { color: var(--text-1); margin: 20px 0 12px; font-weight: 700; }
.prose h2 { font-size: 20px; }
.prose h3 { font-size: 16px; color: var(--blue-400); }
.prose p { margin: 12px 0; }
.prose ul, .prose ol { margin: 12px 0 12px 22px; }
.prose li { margin: 6px 0; }
.prose b, .prose strong { color: var(--text-1); }
.prose code {
  background: rgba(59,130,246,.12);
  color: var(--blue-400);
  padding: 2px 6px;
  border-radius: 4px;
  font-family: var(--font-mono);
  font-size: 0.9em;
  border: 1px solid rgba(59,130,246,.15);
}
.prose pre {
  background: var(--bg-1);
  border: 1px solid var(--border-2);
  border-radius: 10px;
  padding: 16px 20px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.6;
  color: var(--text-1);
  margin: 16px 0;
}
[data-theme="light"] .prose pre { background: #f1f3f7; color: #0a0b0f; }
.prose a { text-decoration: underline; text-underline-offset: 3px; }

/* AUTH */
.auth-wrap {
  display: flex;
  justify-content: center;
  align-items: center;
  padding: 60px 20px;
  min-height: calc(100vh - 64px);
}
.auth-card {
  background: rgba(15, 17, 22, 0.72);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid var(--border-2);
  border-radius: 20px;
  padding: 40px;
  width: 100%;
  max-width: 420px;
  box-shadow: 0 16px 48px rgba(0,0,0,.55);
}
.auth-card h1 {
  color: var(--text-1);
  font-size: 22px;
  font-weight: 700;
  text-align: center;
  margin-bottom: 24px;
}
.auth-card label {
  display: block;
  color: var(--text-2);
  font-size: 13px;
  font-weight: 500;
  margin-bottom: 16px;
}
.auth-card input {
  display: block;
  width: 100%;
  margin-top: 6px;
  padding: 10px 14px;
  background: rgba(0,0,0,.45);
  border: 1px solid var(--border-2);
  border-radius: 10px;
  color: var(--text-1);
  font-size: 14px;
  font-family: inherit;
  transition: all .25s var(--ease);
}
[data-theme="light"] .auth-card input { background: rgba(0,0,0,.03); }
.auth-card input:focus {
  outline: none;
  border-color: var(--blue);
  box-shadow: 0 0 0 3px rgba(59,130,246,.15);
}
.hint {
  font-size: 12px;
  color: var(--text-3);
  margin: -6px 0 14px;
}
.auth-link {
  text-align: center;
  margin-top: 18px;
  color: var(--text-3);
  font-size: 13px;
}

/* PROFILE */
.profile-card { max-width: 1000px; }
.profile-header {
  display: flex;
  align-items: center;
  gap: 20px;
  padding-bottom: 22px;
  margin-bottom: 28px;
  border-bottom: 1px solid var(--border);
}
.profile-avatar {
  width: 72px;
  height: 72px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  font-size: 28px;
  font-weight: 700;
  box-shadow: 0 8px 24px rgba(59,130,246,.3);
  flex-shrink: 0;
}
.profile-titles { flex: 1; min-width: 0; }
.profile-titles h1 { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 4px; }
.role-chip {
  padding: 5px 12px;
  border-radius: 999px;
  border: 1px solid;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  background: rgba(0,0,0,.25);
  white-space: nowrap;
  margin-left: auto;
}
.section-title {
  color: var(--text-1);
  font-size: 14px;
  font-weight: 600;
  margin: 28px 0 14px;
  padding-left: 10px;
  border-left: 2px solid var(--blue);
}
.profile-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
}
.profile-stat {
  background: rgba(0,0,0,.3);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  transition: all .25s var(--ease);
}
[data-theme="light"] .profile-stat { background: rgba(0,0,0,.02); }
.profile-stat:hover {
  border-color: var(--border-hover);
  transform: translateY(-1px);
}
.stat-label {
  display: block;
  font-size: 10px;
  color: var(--text-3);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  font-weight: 600;
  margin-bottom: 6px;
}
.stat-value { display: block; font-size: 14px; color: var(--text-1); font-weight: 500; }
.stat-mono {
  font-family: var(--font-mono);
  font-size: 16px;
  color: var(--blue-400);
  letter-spacing: 0.05em;
}
.permissions-list {
  list-style: none;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 8px;
}
.permissions-list li {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  background: rgba(34,197,94,.05);
  border: 1px solid rgba(34,197,94,.15);
  border-radius: 10px;
  font-size: 13px;
  color: var(--text-2);
  transition: all .25s var(--ease);
}
.permissions-list li:hover {
  background: rgba(34,197,94,.1);
  border-color: rgba(34,197,94,.35);
  transform: translateX(2px);
}
.perm-check { color: var(--green); font-weight: 700; }

/* TABLE */
.table-wrap { overflow-x: auto; }
.users-table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }
.users-table th, .users-table td {
  padding: 12px 14px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
.users-table th {
  color: var(--text-3);
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
}
.users-table tbody tr:hover { background: rgba(255,255,255,.025); }
.users-table code {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--blue-400);
  background: rgba(59,130,246,.1);
  padding: 2px 6px;
  border-radius: 4px;
}
.inline-form { display: flex; gap: 6px; align-items: center; }
.inline-form select {
  padding: 6px 10px;
  background: rgba(0,0,0,.5);
  color: var(--text-1);
  border: 1px solid var(--border-2);
  border-radius: 8px;
  font-size: 12px;
}
[data-theme="light"] .inline-form select { background: #fff; }

/* SEARCH */
.search-results { list-style: none; margin-top: 16px; }
.search-results li { border-bottom: 1px solid var(--border); }
.search-results a {
  display: block;
  padding: 14px 12px;
  border-radius: 10px;
  transition: all .25s var(--ease);
}
.search-results a:hover {
  background: rgba(59,130,246,.06);
  transform: translateX(3px);
}
.search-results a b { display: block; font-size: 15px; color: var(--text-1); margin-bottom: 3px; }
.search-results a span { color: var(--text-3); font-size: 13px; }

/* TOASTS */
.toast-container {
  position: fixed;
  top: 80px;
  right: 20px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  z-index: 200;
}
.toast {
  padding: 12px 18px;
  border-radius: 10px;
  background: rgba(15,17,22,.95);
  backdrop-filter: blur(16px);
  border: 1px solid var(--border-2);
  border-left: 3px solid var(--blue);
  color: var(--text-1);
  font-size: 13px;
  box-shadow: 0 16px 48px rgba(0,0,0,.55);
  animation: slideIn .35s var(--ease) both;
  transition: opacity .3s, transform .3s;
}
[data-theme="light"] .toast { background: rgba(255,255,255,.96); }
.toast-success { border-left-color: var(--green); }
.toast-error { border-left-color: var(--red); }
.toast-warning { border-left-color: var(--amber); }
@keyframes slideIn {
  from { opacity: 0; transform: translateX(20px); }
  to { opacity: 1; transform: translateX(0); }
}

/* REVEAL */
.reveal {
  opacity: 0;
  transform: translateY(16px);
  transition: opacity .55s var(--ease), transform .55s var(--ease);
}
.reveal.in-view { opacity: 1; transform: translateY(0); }

/* RESPONSIVE */
@media (max-width: 900px) {
  .topbar { padding: 10px 14px; gap: 10px; }
  .search-form { max-width: 220px; }
  .brand { font-size: 16px; }
  .profile-display { display: none; }
  .profile-link { padding: 4px; }

  .layout { flex-direction: column; }
  .sidebar {
    width: 100%;
    padding: 12px;
    border-right: 0;
    border-bottom: 1px solid var(--border);
  }
  .burger { display: block; }
  .sidebar nav { display: none; }
  .sidebar nav.open { display: flex; }

  .content { padding: 20px 16px; }
  .content-card { padding: 22px 20px; border-radius: 14px; }
  .animated-title { font-size: 22px; }
  .profile-header { flex-wrap: wrap; gap: 14px; }
  .profile-avatar { width: 56px; height: 56px; font-size: 22px; }
  .role-chip { margin-left: 0; }
}
"""


@app.route("/static/style.css")
def serve_css():
    return Response(CSS_CONTENT, mimetype="text/css")


# ============================================================
# ВСТРОЕННЫЕ HTML-ШАБЛОНЫ
# ============================================================

BASE_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#050507">
  <title>{% block title %}Test Arnee{% endblock %}</title>
  <script>
    (function () {
      try {
        var saved = localStorage.getItem('theme');
        var theme = saved === 'light' || saved === 'dark'
          ? saved
          : (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
        document.documentElement.dataset.theme = theme;
      } catch (e) {
        document.documentElement.dataset.theme = 'dark';
      }
    })();
  </script>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-left">
      <form class="search-form" action="{{ url_for('search') }}" method="get">
        <input type="search" name="q" placeholder="Поиск по разделам…" value="{{ q or '' }}" maxlength="100">
        <button type="submit" aria-label="Найти">🔍</button>
      </form>
    </div>

    <div class="user-info">
      <button type="button" id="theme-toggle" class="theme-toggle" aria-label="Переключить тему" title="Тема">
        <span class="theme-icon">🌓</span>
      </button>

      {% if current_user.is_authenticated %}
        <a href="{{ url_for('profile') }}" class="profile-link" title="Личный кабинет">
          <span class="avatar-mini" style="background: {{ current_user.role_color }}">
            {{ current_user.username[0] | upper }}
          </span>
          <span class="profile-display" style="color: {{ current_user.role_color }}">
            {{ current_user.display_name }}
          </span>
        </a>
        {% if current_user.is_admin %}
          <a href="{{ url_for('admin_users') }}" class="btn btn-outline">Админка</a>
        {% endif %}
        <a href="{{ url_for('logout') }}" class="btn btn-outline">Выйти</a>
      {% else %}
        <a href="{{ url_for('login') }}" class="btn btn-outline">Вход</a>
        <a href="{{ url_for('register') }}" class="btn btn-primary">Регистрация</a>
      {% endif %}
    </div>

    <a class="brand" href="{{ url_for('index') }}">
      <span class="logo-dot"></span>
      Test Arnee
    </a>
  </header>

  {% block body %}{% endblock %}

  <div class="toast-container" aria-live="polite">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% for cat, msg in messages %}
        <div class="toast toast-{{ cat }}">{{ msg }}</div>
      {% endfor %}
    {% endwith %}
  </div>

  <script>
    (function () {
      var root = document.documentElement;
      var btn = document.getElementById('theme-toggle');
      if (btn) {
        btn.addEventListener('click', function () {
          var next = root.dataset.theme === 'light' ? 'dark' : 'light';
          root.dataset.theme = next;
          try { localStorage.setItem('theme', next); } catch (e) {}
        });
      }

      var burger = document.querySelector('.burger');
      if (burger) {
        burger.addEventListener('click', function () {
          var nav = document.getElementById('main-nav');
          if (nav) nav.classList.toggle('open');
        });
      }

      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add('in-view');
            io.unobserve(entry.target);
          }
        });
      }, { threshold: 0.12 });
      document.querySelectorAll('.reveal').forEach(function (el) { io.observe(el); });

      document.querySelectorAll('.toast').forEach(function (t) {
        setTimeout(function () {
          t.style.opacity = '0';
          t.style.transform = 'translateX(24px)';
          setTimeout(function () { t.remove(); }, 300);
        }, 4500);
      });
    })();
  </script>
</body>
</html>
"""

INDEX_HTML = """{% extends "base.html" %}
{% block title %}{{ current.title }} — Test Arnee{% endblock %}
{% block body %}
<div class="layout">
  <aside class="sidebar">
    <button class="burger" type="button">☰ Разделы</button>
    <nav id="main-nav">
      {% for s in sections %}
        <a href="{{ url_for('index', slug=s.slug) }}"
           class="nav-item {% if s.id == current.id %}active{% endif %}"
           data-order="{{ s.order }}">
          <span class="nav-icon">{{ s.icon }}</span>
          <span>{{ s.title }}</span>
          {% if s.min_role > 0 %}<span class="lock" title="Ограниченный доступ">🔒</span>{% endif %}
        </a>
      {% endfor %}
    </nav>
  </aside>

  <main class="content">
    <article class="content-card reveal">
      <div class="page-head">
        <h1 class="animated-title">{{ current.icon }} {{ current.title }}</h1>
        {% if current.subtitle %}
          <p class="subtitle">{{ current.subtitle }}</p>
        {% endif %}
        <div class="meta">
          <span>👁 {{ current.views }} просмотров</span>
          {% if current.min_role > 0 %}
            <span>🔒 {{ {1:'Менеджер+', 2:'Админ+', 3:'Владелец'}[current.min_role] }}</span>
          {% endif %}
        </div>
      </div>
      <div class="prose">{{ current.content | safe }}</div>
    </article>
  </main>
</div>
{% endblock %}
"""

LOGIN_HTML = """{% extends "base.html" %}
{% block title %}Вход — Test Arnee{% endblock %}
{% block body %}
<div class="auth-wrap">
  <div class="auth-card reveal">
    <h1>Вход</h1>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>Логин
        <input type="text" name="username" required autofocus maxlength="80" autocomplete="username">
      </label>
      <label>Пароль
        <input type="password" name="password" required maxlength="128" autocomplete="current-password">
      </label>
      <button type="submit" class="btn btn-primary btn-full">Войти</button>
    </form>
    <p class="auth-link">Нет аккаунта? <a href="{{ url_for('register') }}">Регистрация</a></p>
  </div>
</div>
{% endblock %}
"""

REGISTER_HTML = """{% extends "base.html" %}
{% block title %}Регистрация — Test Arnee{% endblock %}
{% block body %}
<div class="auth-wrap">
  <div class="auth-card reveal">
    <h1>Регистрация</h1>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>Логин
        <input type="text" name="username" required autofocus minlength="3" maxlength="80"
               pattern="[A-Za-z0-9_.\-]+" autocomplete="username">
      </label>
      <label>Email
        <input type="email" name="email" required maxlength="120" autocomplete="email">
      </label>
      <label>Пароль
        <input type="password" name="password" required minlength="8" maxlength="128"
               autocomplete="new-password">
      </label>
      <p class="hint">Минимум 8 символов.</p>
      <button type="submit" class="btn btn-primary btn-full">Создать аккаунт</button>
    </form>
    <p class="auth-link">Уже есть аккаунт? <a href="{{ url_for('login') }}">Войти</a></p>
  </div>
</div>
{% endblock %}
"""

PROFILE_HTML = """{% extends "base.html" %}
{% block title %}Личный кабинет — Test Arnee{% endblock %}
{% block body %}
<div class="layout">
  <aside class="sidebar">
    <nav>
      <a href="{{ url_for('index') }}" class="nav-item">
        <span class="nav-icon">🏠</span> Главная
      </a>
      <a href="{{ url_for('profile') }}" class="nav-item active">
        <span class="nav-icon">👤</span> Личный кабинет
      </a>
      {% if current_user.is_admin %}
        <a href="{{ url_for('admin_users') }}" class="nav-item">
          <span class="nav-icon">👥</span> Пользователи
        </a>
      {% endif %}
    </nav>
  </aside>

  <main class="content">
    <article class="content-card reveal profile-card">
      <div class="profile-header">
        <div class="profile-avatar"
             style="background: linear-gradient(135deg, {{ user.role_color }}, #1e3a8a)">
          {{ user.username[0] | upper }}
        </div>
        <div class="profile-titles">
          <h1 class="animated-title">{{ user.display_name }}</h1>
          <p class="subtitle">Личный кабинет</p>
        </div>
        <span class="role-chip"
              style="color: {{ user.role_color }}; border-color: {{ user.role_color }}">
          {{ user.role_icon }} {{ user.role_name }}
        </span>
      </div>

      <h2 class="section-title">📋 Информация об аккаунте</h2>
      <div class="profile-grid">
        <div class="profile-stat">
          <span class="stat-label">Номер регистрации</span>
          <span class="stat-value stat-mono">{{ user.registration_number }}</span>
        </div>
        <div class="profile-stat">
          <span class="stat-label">Логин</span>
          <span class="stat-value">{{ user.username }}</span>
        </div>
        <div class="profile-stat">
          <span class="stat-label">Email</span>
          <span class="stat-value">{{ user.email }}</span>
        </div>
        <div class="profile-stat">
          <span class="stat-label">Роль</span>
          <span class="stat-value" style="color: {{ user.role_color }}">
            {{ user.role_icon }} {{ user.role_name }}
          </span>
        </div>
        <div class="profile-stat">
          <span class="stat-label">Дата регистрации</span>
          <span class="stat-value">{{ user.created_at.strftime('%d.%m.%Y') }}</span>
        </div>
        <div class="profile-stat">
          <span class="stat-label">Последний вход</span>
          <span class="stat-value">
            {% if user.last_login %}
              {{ user.last_login.strftime('%d.%m.%Y %H:%M') }}
            {% else %}—{% endif %}
          </span>
        </div>
      </div>

      <h2 class="section-title">🔑 Права и возможности</h2>
      <ul class="permissions-list">
        {% for perm in user.permissions %}
          <li><span class="perm-check">✓</span> {{ perm }}</li>
        {% endfor %}
      </ul>
    </article>
  </main>
</div>
{% endblock %}
"""

SEARCH_HTML = """{% extends "base.html" %}
{% block title %}Поиск — Test Arnee{% endblock %}
{% block body %}
<div class="auth-wrap">
  <div class="content-card reveal">
    <h1 class="animated-title">🔍 Поиск</h1>
    <form action="{{ url_for('search') }}" method="get" class="search-form big">
      <input type="search" name="q" value="{{ q }}" placeholder="Введите запрос…" maxlength="100" autofocus>
      <button type="submit" class="btn btn-primary">Найти</button>
    </form>

    {% if q %}
      <p class="subtitle">Найдено: {{ results|length }} по запросу «{{ q }}»</p>
    {% endif %}

    {% if results %}
      <ul class="search-results">
        {% for r in results %}
          <li>
            <a href="{{ url_for('index', slug=r.slug) }}">
              <b>{{ r.icon }} {{ r.title }}</b>
              {% if r.subtitle %}<span>{{ r.subtitle }}</span>{% endif %}
            </a>
          </li>
        {% endfor %}
      </ul>
    {% elif q and q|length >= 2 %}
      <p>Ничего не найдено. Попробуйте другой запрос.</p>
    {% endif %}
  </div>
</div>
{% endblock %}
"""

ADMIN_USERS_HTML = """{% extends "base.html" %}
{% block title %}Пользователи — Test Arnee{% endblock %}
{% block body %}
<div class="layout">
  <aside class="sidebar">
    <nav>
      <a href="{{ url_for('index') }}" class="nav-item">
        <span class="nav-icon">🏠</span> Главная
      </a>
      <a href="{{ url_for('profile') }}" class="nav-item">
        <span class="nav-icon">👤</span> Кабинет
      </a>
      <a href="{{ url_for('admin_users') }}" class="nav-item active">
        <span class="nav-icon">👥</span> Пользователи
      </a>
    </nav>
  </aside>

  <main class="content">
    <article class="content-card reveal">
      <h1 class="animated-title">👥 Пользователи</h1>
      <div class="table-wrap">
        <table class="users-table">
          <thead>
            <tr>
              <th>№</th>
              <th>Логин</th>
              <th>Email</th>
              <th>Роль</th>
              <th>Изменение роли</th>
            </tr>
          </thead>
          <tbody>
            {% for u in users %}
              <tr>
                <td><code>{{ u.registration_number }}</code></td>
                <td>{{ u.username }}</td>
                <td>{{ u.email }}</td>
                <td>
                  <span class="role-chip"
                        style="color:{{ u.role_color }}; border-color:{{ u.role_color }}">
                    {{ u.role_icon }} {{ u.role_name }}
                  </span>
                </td>
                <td>
                  {% if u.role != 3 %}
                    <form method="post" action="{{ url_for('set_role', uid=u.id) }}" class="inline-form">
                      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                      <select name="role">
                        {% for r, name in [(0, 'Пользователь'), (1, 'Менеджер'), (2, 'Администратор')] %}
                          {% if current_user.has_role(r) %}
                            <option value="{{ r }}" {% if u.role == r %}selected{% endif %}>{{ name }}</option>
                          {% endif %}
                        {% endfor %}
                      </select>
                      <button type="submit" class="btn btn-outline">OK</button>
                    </form>
                  {% else %}
                    —
                  {% endif %}
                </td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </article>
  </main>
</div>
{% endblock %}
"""

ERROR_403_HTML = """{% extends "base.html" %}
{% block body %}
<div class="auth-wrap">
  <div class="auth-card" style="text-align:center">
    <h1>403</h1>
    <p>Доступ запрещён. Недостаточно прав.</p>
    <a href="{{ url_for('index') }}" class="btn btn-primary">На главную</a>
  </div>
</div>
{% endblock %}
"""

ERROR_404_HTML = """{% extends "base.html" %}
{% block body %}
<div class="auth-wrap">
  <div class="auth-card" style="text-align:center">
    <h1>404</h1>
    <p>Страница не найдена.</p>
    <a href="{{ url_for('index') }}" class="btn btn-primary">На главную</a>
  </div>
</div>
{% endblock %}
"""

ERROR_429_HTML = """{% extends "base.html" %}
{% block body %}
<div class="auth-wrap">
  <div class="auth-card" style="text-align:center">
    <h1>429</h1>
    <p>Слишком много запросов. Подождите немного.</p>
    <a href="{{ url_for('index') }}" class="btn btn-primary">На главную</a>
  </div>
</div>
{% endblock %}
"""


def render_tpl(template_str, **kwargs):
    return render_template_string(template_str, **kwargs)


# ============================================================
# МАРШРУТЫ
# ============================================================

@app.route("/")
@app.route("/section/<slug>")
@limiter.limit("120 per minute")
def index(slug="home"):
    section = Section.query.filter_by(slug=slug).first_or_404()
    if not can_access(section):
        if not current_user.is_authenticated:
            flash("Этот раздел доступен после входа", "warning")
            return redirect(url_for("login", next=request.path))
        abort(403)

    Section.query.filter_by(id=section.id).update(
        {Section.views: Section.views + 1}
    )
    db.session.commit()

    sections = [
        s for s in Section.query.order_by(Section.order).all()
        if can_access(s)
    ]
    return render_tpl(INDEX_HTML, sections=sections, current=section)


@app.route("/search")
@limiter.limit("30 per minute")
def search():
    q = (request.args.get("q") or "").strip()[:100]
    results = []
    if len(q) >= 2:
        safe_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        found = Section.query.filter(
            Section.title.ilike(f"%{safe_q}%", escape="\\") |
            Section.subtitle.ilike(f"%{safe_q}%", escape="\\") |
            Section.content.ilike(f"%{safe_q}%", escape="\\")
        ).order_by(Section.order).limit(50).all()
        results = [s for s in found if can_access(s)]
    return render_tpl(SEARCH_HTML, results=results, q=q)


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()[:80]
        email = (request.form.get("email") or "").strip()[:120].lower()
        password = (request.form.get("password") or "")[:128]

        if len(username) < 3 or not re.fullmatch(r"[A-Za-z0-9_.\-]+", username):
            flash("Логин: минимум 3 символа (латиница, цифры, _ . -)", "error")
            return render_tpl(REGISTER_HTML), 400
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Некорректный email", "error")
            return render_tpl(REGISTER_HTML), 400
        if len(password) < 8:
            flash("Пароль — минимум 8 символов", "error")
            return render_tpl(REGISTER_HTML), 400

        if User.query.filter(
            (User.username == username) | (User.email == email)
        ).first():
            flash("Пользователь с таким логином или email уже существует", "error")
            return render_tpl(REGISTER_HTML), 400

        user = User(username=username, email=email, role=Role.USER)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        login_user(user, remember=True)
        flash("Добро пожаловать!", "success")
        return redirect(url_for("index"))

    return render_tpl(REGISTER_HTML)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()[:80]
        password = (request.form.get("password") or "")[:128]
        user = User.query.filter_by(username=username).first()

        if not user or not user.is_active or not user.check_password(password):
            flash("Неверный логин или пароль", "error")
            return render_tpl(LOGIN_HTML), 401

        user.last_login = utcnow()
        db.session.commit()
        login_user(user, remember=True)
        flash("Вы вошли в систему", "success")

        nxt = request.args.get("next") or ""
        if nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("index"))

    return render_tpl(LOGIN_HTML)


@app.route("/logout")
def logout():
    logout_user()
    flash("Вы вышли", "success")
    return redirect(url_for("index"))


@app.route("/profile")
@login_required
@limiter.limit("60 per minute")
def profile():
    return render_tpl(PROFILE_HTML, user=current_user)


@app.route("/admin/users")
@role_required(Role.ADMIN)
@limiter.limit("60 per minute")
def admin_users():
    users = User.query.order_by(User.id.asc()).all()
    return render_tpl(ADMIN_USERS_HTML, users=users)


@app.route("/admin/users/<int:uid>/role", methods=["POST"])
@role_required(Role.ADMIN)
@limiter.limit("30 per minute")
def set_role(uid):
    target = db.session.get(User, uid) or abort(404)
    try:
        new_role = int(request.form.get("role", "0"))
    except ValueError:
        abort(400)

    if new_role not in Role.NAMES:
        abort(400)
    if target.role == Role.OWNER:
        abort(403)
    if new_role > current_user.role or new_role == Role.OWNER:
        abort(403)

    target.role = new_role
    db.session.commit()
    flash(f"{target.username} → {Role.NAMES[new_role]}", "success")
    return redirect(url_for("admin_users"))


@app.errorhandler(403)
def error_403(_):
    return render_tpl(ERROR_403_HTML), 403


@app.errorhandler(404)
def error_404(_):
    return render_tpl(ERROR_404_HTML), 404


@app.errorhandler(429)
def error_429(_):
    return render_tpl(ERROR_429_HTML), 429


# ============================================================
# АВТО-ИНИЦИАЛИЗАЦИЯ БД И КОНТЕНТ
# ============================================================

def seed_data():
    if Section.query.first() is None:
        sections = [
            Section(
                slug="home",
                title="Главная",
                subtitle="Добро пожаловать в мир Web-Кодинга",
                icon="🏠",
                order=1,
                min_role=Role.USER,
                content=(
                    "<h2>Test Arnee — учебный портал по веб-разработке</h2>"
                    "<p>Здесь собраны материалы по созданию сайтов: от HTML и CSS до Flask, "
                    "баз данных, безопасности и DevOps.</p>"
                    "<h3>Роли на сайте</h3>"
                    "<ul>"
                    "<li><b>Пользователь</b> — базовые разделы, поиск, личный кабинет</li>"
                    "<li><b>Менеджер</b> — дополнительные материалы по базам данных</li>"
                    "<li><b>Администратор</b> — безопасность, DevOps, управление пользователями</li>"
                    "<li><b>Владелец</b> — полный контроль и служебная панель</li>"
                    "</ul>"
                ),
            ),
            Section(
                slug="html",
                title="HTML — фундамент веба",
                subtitle="Структура, семантика, доступность",
                icon="📄",
                order=2,
                min_role=Role.USER,
                content=(
                    "<h2>Что такое HTML</h2>"
                    "<p><b>HTML</b> (HyperText Markup Language) описывает структуру веб-страницы. "
                    "Браузер строит DOM-дерево, которое затем оформляется CSS и оживляется JavaScript.</p>"
                    "<h3>Семантические теги</h3>"
                    "<ul>"
                    "<li><code>&lt;header&gt;</code>, <code>&lt;footer&gt;</code>, <code>&lt;nav&gt;</code></li>"
                    "<li><code>&lt;main&gt;</code> — основное содержимое</li>"
                    "<li><code>&lt;article&gt;</code>, <code>&lt;section&gt;</code>, <code>&lt;aside&gt;</code></li>"
                    "</ul>"
                    "<h3>Пример</h3>"
                    "<pre>&lt;!DOCTYPE html&gt;\n&lt;html lang=\"ru\"&gt;\n"
                    "&lt;head&gt;&lt;meta charset=\"UTF-8\"&gt;&lt;/head&gt;\n"
                    "&lt;body&gt;&lt;h1&gt;Привет&lt;/h1&gt;&lt;/body&gt;\n&lt;/html&gt;</pre>"
                ),
            ),
            Section(
                slug="css",
                title="CSS — стили и вёрстка",
                subtitle="Flexbox, Grid, адаптив, анимации",
                icon="🎨",
                order=3,
                min_role=Role.USER,
                content=(
                    "<h2>CSS</h2>"
                    "<p>CSS отвечает за цвета, отступы, шрифты, сетки и анимации.</p>"
                    "<h3>Flexbox</h3>"
                    "<pre>.row { display: flex; gap: 16px; align-items: center; }</pre>"
                    "<h3>Grid</h3>"
                    "<pre>.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }</pre>"
                    "<h3>Анимации</h3>"
                    "<p>Анимируйте <code>transform</code> и <code>opacity</code> — это плавно и производительно.</p>"
                ),
            ),
            Section(
                slug="javascript",
                title="JavaScript",
                subtitle="DOM, события, fetch, async/await",
                icon="⚡",
                order=4,
                min_role=Role.USER,
                content=(
                    "<h2>JavaScript в браузере</h2>"
                    "<p>JS делает страницу интерактивной: реагирует на клики, отправляет запросы, обновляет DOM.</p>"
                    "<h3>Пример</h3>"
                    "<pre>const el = document.querySelector('.box');\nel.textContent = 'Новый текст';</pre>"
                    "<h3>Асинхронность</h3>"
                    "<pre>async function loadData() {\n  const res = await fetch('/api/users');\n  return res.json();\n}</pre>"
                ),
            ),
            Section(
                slug="python",
                title="Python + Flask",
                subtitle="Маршруты, шаблоны, формы, сессии",
                icon="🐍",
                order=5,
                min_role=Role.USER,
                content=(
                    "<h2>Flask</h2>"
                    "<p>Flask — микрофреймворк для бэкенда: маршрутизация, Jinja2, сессии, формы.</p>"
                    "<h3>Минимальное приложение</h3>"
                    "<pre>from flask import Flask\napp = Flask(__name__)\n\n"
                    "@app.route('/')\ndef home():\n    return 'Hello'</pre>"
                    "<h3>Шаблоны Jinja2</h3>"
                    "<p>Автоматически экранируют HTML — защита от XSS.</p>"
                ),
            ),
            Section(
                slug="database",
                title="Базы данных и SQL",
                subtitle="SQLite, PostgreSQL, ORM, индексы",
                icon="🗄",
                order=6,
                min_role=Role.MANAGER,
                content=(
                    "<h2>Раздел для менеджеров и выше</h2>"
                    "<p>Данные хранятся в реляционных БД: SQLite для старта, PostgreSQL для продакшена.</p>"
                    "<h3>SQLAlchemy</h3>"
                    "<pre>class User(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n"
                    "    name = db.Column(db.String(80), nullable=False)</pre>"
                    "<p>ORM защищает от SQL-инъекций при правильном использовании.</p>"
                ),
            ),
            Section(
                slug="security",
                title="Безопасность веб-приложений",
                subtitle="OWASP Top 10 на практике",
                icon="🔐",
                order=7,
                min_role=Role.ADMIN,
                content=(
                    "<h2>Раздел для администраторов и выше</h2>"
                    "<p>Безопасность — основа любого сайта.</p>"
                    "<h3>Меры защиты</h3>"
                    "<ul>"
                    "<li>CSRF-токены для всех форм</li>"
                    "<li>Rate limiting от брутфорса и флуда</li>"
                    "<li>Security headers: CSP, X-Frame-Options, nosniff</li>"
                    "<li>Хэширование паролей (Werkzeug)</li>"
                    "<li>Экранирование SQL LIKE и Jinja2</li>"
                    "</ul>"
                ),
            ),
            Section(
                slug="devops",
                title="DevOps: деплой",
                subtitle="Render, Gunicorn, Docker, Nginx",
                icon="🚀",
                order=8,
                min_role=Role.ADMIN,
                content=(
                    "<h2>Раздел для администраторов и выше</h2>"
                    "<h3>Render</h3>"
                    "<p>Build Command: <code>pip install flask flask-sqlalchemy flask-login flask-wtf flask-limiter python-dotenv gunicorn</code></p>"
                    "<p>Start Command: <code>gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 app:app</code></p>"
                    "<h3>Gunicorn</h3>"
                    "<p>Production WSGI-сервер. Для SQLite используйте 1 worker с потоками.</p>"
                ),
            ),
            Section(
                slug="owner",
                title="Панель владельца",
                subtitle="Служебный раздел",
                icon="👑",
                order=9,
                min_role=Role.OWNER,
                content=(
                    "<h2>Только для владельца</h2>"
                    "<p>Полный доступ к системе и управлению ролями.</p>"
                    "<p>Пользователи и назначение ролей: <code>/admin/users</code></p>"
                ),
            ),
        ]
        db.session.add_all(sections)

    owner_username = os.environ.get("OWNER_USERNAME", "owner")
    owner_password = os.environ.get("OWNER_PASSWORD", "ChangeMe123!")

    if not User.query.filter_by(role=Role.OWNER).first():
        owner = User(
            username=owner_username,
            email=f"{owner_username}@arnee.local",
            role=Role.OWNER,
        )
        owner.set_password(owner_password)
        db.session.add(owner)

    db.session.commit()


# Инициализация при старте (важно для Gunicorn на Render)
with app.app_context():
    db.create_all()
    seed_data()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
