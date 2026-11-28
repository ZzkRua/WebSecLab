"""首页、学习面板和报告导出。"""
import csv
import io
import json
from datetime import datetime, timezone

from flask import Blueprint, Response, g, redirect, render_template, url_for

from .auth import login_required
from .db import get_db
from .labs import LABS

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    completions = set()
    if g.user:
        completions = {r["lab_slug"] for r in get_db().execute(
            "SELECT lab_slug FROM completions WHERE user_id = ?", (g.user["id"],)
        )}
    return render_template("index.html", labs=LABS, completions=completions)


@bp.get("/dashboard")
@login_required
def dashboard():
    completions = {r["lab_slug"] for r in get_db().execute(
        "SELECT lab_slug FROM completions WHERE user_id = ?", (g.user["id"],)
    )}
    return render_template("dashboard.html", labs=LABS, completions=completions)


@bp.get("/report")
@login_required
def report():
    db = get_db()
    done = {r["lab_slug"] for r in db.execute(
        "SELECT lab_slug FROM completions WHERE user_id = ?", (g.user["id"],)
    )}
    return render_template("report.html", labs=LABS, completions=done)


@bp.get("/report/download/<fmt>")
@login_required
def download_report(fmt):
    if fmt not in {"json", "csv"}:
        return redirect(url_for("main.report"))
    db = get_db()
    done_rows = db.execute(
        "SELECT lab_slug, completed_at FROM completions WHERE user_id = ? ORDER BY completed_at",
        (g.user["id"],),
    ).fetchall()
    done = {r["lab_slug"]: r["completed_at"] for r in done_rows}
    results = [{"slug": slug, "title": lab["title"], "status": "已完成" if slug in done else "未完成",
                "completed_at": done.get(slug)} for slug, lab in LABS.items()]
    if fmt == "json":
        body = json.dumps({"project": "WebSecLab", "username": g.user["username"],
                           "generated_at": datetime.now(timezone.utc).isoformat(),
                           "summary": {"completed": len(done), "total": len(LABS)}, "labs": results},
                          ensure_ascii=False, indent=2)
        mimetype, filename = "application/json; charset=utf-8", "webseclab-report.json"
    else:
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=["slug", "title", "status", "completed_at"])
        writer.writeheader()
        writer.writerows(results)
        body = "\ufeff" + output.getvalue()
        mimetype, filename = "text/csv; charset=utf-8", "webseclab-report.csv"
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

