"""WebSecLab 应用工厂。"""
import os
import secrets
from hmac import compare_digest
from pathlib import Path

from flask import Flask, abort, g, render_template, request, session

from .db import close_db, get_db, init_app as init_db_app


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    env_secret = os.environ.get("WEBSECLAB_SECRET")
    app.config.from_mapping(
        SECRET_KEY=env_secret or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "webseclab.sqlite3"),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("WEBSECLAB_HTTPS", "0") == "1",
    )
    if test_config:
        app.config.update(test_config)
    if not env_secret and not app.config.get("TESTING"):
        app.logger.warning("未设置 WEBSECLAB_SECRET，已为当前进程生成临时随机密钥；重启后现有会话将失效。")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    init_db_app(app)
    app.teardown_appcontext(close_db)

    @app.before_request
    def load_user_and_check_csrf():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        g.user = None
        uid = session.get("user_id")
        if uid:
            g.user = get_db().execute("SELECT id, username, role FROM users WHERE id = ?", (uid,)).fetchone()
            if g.user is None:
                session.clear()
        if request.method == "POST":
            if not compare_digest(str(request.form.get("csrf_token", "")), str(session.get("csrf_token", ""))):
                abort(400, description="CSRF 校验失败，请刷新页面重试。")

    @app.after_request
    def security_headers(response):
        # 已由路由设置的专用 CSP 原样保留；其他响应（包括错误和重定向）使用全局 CSP。
        if not response.headers.get("Content-Security-Policy"):
            response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        return response

    @app.context_processor
    def template_helpers():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"], "current_user": g.user}

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def handle_http_error(error):
        code = error.code
        messages = {400: "请求无法通过安全校验，请刷新页面后重试。", 403: "你没有权限访问此页面。",
                    404: "没有找到这个页面。", 413: "请求文件超过 2 MB 限制。"}
        return render_template("error.html", code=code, message=messages.get(code, "请求无法处理。")), code

    from .auth import bp as auth_bp
    from .labs import bp as labs_bp
    from .main import bp as main_bp
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(labs_bp)
    return app

