"""注册、登录、退出与管理员专属用户管理。"""
import re
import secrets
import sqlite3
from functools import wraps
from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__)


def _is_safe_next_url(target):
    """仅允许站内相对路径，拦截外部域名、反斜杠归一化及控制字符绕过。"""
    if not target or not target.startswith("/") or target.startswith("//"):
        return False
    if "\\" in target or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return False
    parsed = urlsplit(target)
    return parsed.scheme == "" and parsed.netloc == ""


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("请先登录后再进入实验室。", "info")
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@bp.route("/register", methods=("GET", "POST"))
def register():
    if g.user:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = None
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            error = "用户名需为 3–24 位字母、数字或下划线。"
        elif len(password) < 10:
            error = "密码至少需要 10 个字符。"
        elif len(password) > 128:
            error = "密码不能超过 128 个字符。"
        if error is None:
            try:
                get_db().execute(
                    "INSERT INTO users(username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                get_db().commit()
            except sqlite3.IntegrityError:
                error = "这个用户名已被使用。"
            else:
                flash("账号创建成功，请登录。", "success")
                return redirect(url_for("auth.login"))
        flash(error, "error")
    return render_template("auth.html", mode="register")


@bp.route("/login", methods=("GET", "POST"))
def login():
    if g.user:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("用户名或密码不正确。", "error")
        else:
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            next_url = request.args.get("next", "")
            if not _is_safe_next_url(next_url):
                next_url = url_for("main.dashboard")
            return redirect(next_url)
    return render_template("auth.html", mode="login")


@bp.post("/logout")
@login_required
def logout():
    session.clear()
    flash("已安全退出。", "info")
    return redirect(url_for("main.index"))


@bp.get("/admin")
@admin_required
def admin():
    users = get_db().execute("SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users)

