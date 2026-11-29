"""实验蓝图包入口，按漏洞模块拆分路由并保持对外导入兼容。"""
from flask import Blueprint, abort, g, render_template, request

from ..auth import login_required
from ..db import get_db

bp = Blueprint("labs", __name__, url_prefix="/labs")

from .catalog import LABS, _mark_complete  # noqa: E402
from .idor import handle_idor  # noqa: E402
from .sqli import (  # noqa: E402
    SQLI_QUIZ_BANKS,
    SQLI_QUIZ_QUESTIONS,
    SqliQueryError,
    process_sqli_submission,
    safe_product_search,
    vulnerable_product_search,
)
from .ssrf import MOCK_ENDPOINTS, handle_ssrf  # noqa: E402
from .upload import UPLOAD_ALLOWLIST, UPLOAD_SIGNATURES, handle_upload  # noqa: E402
from .xss import XSS_QUIZ_QUESTIONS, _xss_source_sections  # noqa: E402


@bp.route("/<slug>", methods=("GET", "POST"))
@login_required
def lab(slug):
    """其余初版实验（IDOR / 文件上传 / SSRF）的统一分发路由。"""
    if slug not in LABS:
        abort(404)
    result = None
    query = request.form.get("query", "")
    mode = request.form.get("mode", "safe")
    record_id = request.form.get("record_id", "101")
    target = request.form.get("target", "http://lab.example.test/public/status")
    if request.method == "POST":
        if slug == "idor":
            result = handle_idor(mode, record_id)
        elif slug == "upload":
            result = handle_upload(mode, request.files.get("file"))
        elif slug == "ssrf":
            result = handle_ssrf(mode, target)
    completed = get_db().execute(
        "SELECT 1 FROM completions WHERE user_id=? AND lab_slug=?",
        (g.user["id"], slug),
    ).fetchone() is not None
    return render_template(
        "lab.html", slug=slug, lab_info=LABS[slug], result=result, query=query,
        mode=mode, record_id=record_id, target=target, completed=completed,
    )


__all__ = [
    "bp",
    "LABS",
    "_mark_complete",
    "SQLI_QUIZ_BANKS",
    "SQLI_QUIZ_QUESTIONS",
    "SqliQueryError",
    "vulnerable_product_search",
    "safe_product_search",
    "process_sqli_submission",
    "XSS_QUIZ_QUESTIONS",
    "_xss_source_sections",
    "UPLOAD_ALLOWLIST",
    "UPLOAD_SIGNATURES",
    "MOCK_ENDPOINTS",
    "lab",
]
