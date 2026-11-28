"""仅面向本地靶场的安全实验。危险行为被限制在虚构数据或隔离预览中。"""
import ast
import base64
import inspect
import io
import keyword
import re
import secrets
import sqlite3
import sys
import tokenize
from contextlib import contextmanager
from urllib.parse import urlencode, urlparse

from flask import Blueprint, abort, current_app, g, make_response, render_template, request, session, url_for
from jinja2.exceptions import TemplateNotFound
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

from .auth import login_required
from .db import get_db

bp = Blueprint("labs", __name__, url_prefix="/labs")

LABS = {
    "sqli": {"title": "SQL 注入", "icon": "⌕", "level": "入门",
             "summary": "从真实 Flask 路由追踪输入到 SQLite，逐步复现并修复查询逻辑注入。",
             "principle": "SQL 注入发生在程序把不可信输入拼入 SQL 文本时：数据库解析器无法区分开发者写的语法和用户附加的语法。搜索、登录、筛选、排序和按编号读取等凡是动态构造 SQL 的位置都可能出现。",
             "detection": "沿请求参数追踪到 SQL 执行点；比较普通值、引号、条件表达式与注释对查询结构和响应数据的影响；检查是否有参数绑定。",
             "fix": "把所有数据值放在占位符参数中；动态表名或排序字段使用服务端白名单；限制数据库权限并避免向用户返回原始数据库错误。",
             "before": "用户输入与 SQL 语法拼接，能改变 WHERE 条件；影响范围取决于查询语境和数据库账号权限。",
             "after": "SQL 结构先固定，用户输入通过绑定参数作为值传入，不能成为 SQL 操作符或注释。"},
    "xss": {"title": "跨站脚本（XSS）", "icon": "✳", "level": "入门",
            "summary": "在无权限的隔离预览框中比较 HTML 注入与文本安全输出。",
            "principle": "未编码的用户内容进入 HTML 解析上下文，浏览器可能把它解释为标签或脚本。",
            "detection": "追踪不可信数据到 HTML/DOM sink；在隔离预览中观察标签被解释还是按文本显示。",
            "fix": "按输出上下文编码；DOM 更新优先使用 textContent；避免把不可信字符串交给 innerHTML。",
            "before": "innerHTML 将输入当作标记解析（预览运行在禁用同源权限的沙箱 iframe）。",
            "after": "textContent 将输入作为文字显示，不解释标签。"},
    "idor": {"title": "越权访问（IDOR）", "icon": "▤", "level": "入门",
             "summary": "对比仅凭记录编号读取与逐请求校验资源所有权。",
             "principle": "只检查用户已登录而没有验证对象归属，会让用户通过更换 ID 访问他人的对象。",
             "detection": "使用两个模拟记录编号检查响应，并确认服务器端是否按当前用户校验所有权。",
             "fix": "在每次读写中同时约束资源 ID 与当前用户 ID；拒绝访问时返回 403/404。",
             "before": "只按编号查询，示例数据会暴露另一位虚构学员的资料。",
             "after": "查询条件包含当前身份归属，跨用户请求返回拒绝。"},
    "upload": {"title": "文件上传", "icon": "⇧", "level": "中级",
                "summary": "检查文件名与常见图片签名；上传内容不会持久化或执行。",
                "principle": "仅信任扩展名或客户端文件名会带来脚本、路径穿越、内容伪装等风险。",
                "detection": "尝试无扩展名、危险扩展名和路径风格名称；观察服务端校验结果。",
                "fix": "服务端白名单扩展名、限制大小、随机化存储名、隔离存储并校验实际内容类型。",
                "before": "演示模式只依据名称做宽松判断，不核对文件签名。",
                "after": "修复模式规范化名称，并要求白名单扩展名匹配图片签名。"},
    "ssrf": {"title": "服务端请求伪造（SSRF）", "icon": "◎", "level": "中级",
             "summary": "通过完全虚构的地址映射练习目标校验，不发起任何网络请求。",
             "principle": "服务器若直接请求用户提供的 URL，可能被诱导访问内网、云元数据或本机服务。",
             "detection": "检查服务器是否把用户 URL 直接传给网络客户端；尝试本地/内网地址作为字符串样例。",
             "fix": "优先用固定资源标识；严格域名白名单，校验解析 IP、重定向与协议，并限制出口网络。",
             "before": "风险演示只把 URL 映射到虚构响应，不执行 DNS、HTTP 或 socket 操作。",
             "after": "修复模式只允许 lab.example.test 的指定路径，且仍只返回本地模拟数据。"},
}

UPLOAD_ALLOWLIST = {"png", "jpg", "jpeg", "gif"}
UPLOAD_SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
}
MOCK_ENDPOINTS = {
    "http://lab.example.test/public/status": "模拟公开状态：靶场正常。",
    "http://127.0.0.1/admin": "模拟本机管理信息（虚构）：training-only。",
    "http://169.254.169.254/latest/meta-data/": "模拟云元数据（虚构）：不含真实凭据。",
}


def _mark_complete(slug):
    get_db().execute("INSERT OR IGNORE INTO completions(user_id, lab_slug) VALUES (?, ?)",
                     (g.user["id"], slug))
    get_db().commit()


class SqliQueryError(RuntimeError):
    """携带实际 SQL 语句的本地实验异常，便于展示语法错误的成因。"""

    def __init__(self, statement, parameters, original):
        self.statement = statement
        self.parameters = parameters
        self.original = original
        super().__init__(str(original))


SQLI_STEPS = {
    "ordinary": {
        "title": "实验一 · 普通输入走过哪些代码",
        "goal": "先用 Apple 观察输入如何逐步进入后端；本地数据没有 Apple，可再输入 键盘 对比真实命中。",
        "example": "Apple",
    },
    "bypass": {
        "title": "实验二 · 输入改变 WHERE 条件",
        "goal": "在漏洞模式观察恒真表达式如何让本地 SELECT 返回超出名称筛选范围的虚构商品；安全模式应把它当普通文本。",
        "example": "' OR 1=1 --",
    },
    "syntax": {
        "title": "实验三 · 引号进入 SQL 语法上下文",
        "goal": "只提交单引号，观察拼接查询的语法错误；切换安全模式后，同样字符只是一个普通搜索值。",
        "example": "'",
    },
}

SQLI_QUIZ_BANKS = {
    "principle": [
        {"id": "p1", "prompt": "这个实验中的 SQL 注入根因是什么？", "choices": [
            ("syntax", "用户输入被拼进 SQL 文本，数据库把其中一部分当成语法解析。"),
            ("network", "Flask 自动把每个请求转发到了外部网站。"),
            ("encoding", "HTML 模板把商品名称显示成了文字。"),
        ], "answer": "syntax", "explanation": "漏洞出现在 SQL 构造阶段。输入进入 SQL 字符串后，数据库解析的是一条被用户内容改变过的语句。HTML 输出编码解决的是浏览器上下文问题，不能修复 SQL 注入。"},
        {"id": "p2", "prompt": "为什么只在前端限制特殊字符不能作为 SQL 注入的主要修复？", "choices": [
            ("client", "客户端校验可被绕过；服务器仍必须把输入作为数据绑定。"),
            ("quotes", "因为所有引号都会自动变成 SQL 注释。"),
            ("sqlite", "因为 SQLite 不支持 WHERE 子句。"),
        ], "answer": "client", "explanation": "攻击者可以直接构造 HTTP 请求，绕过浏览器脚本。服务端应使用参数化查询，把 SQL 结构与参数值分开；业务校验可以补充，但不能替代参数绑定。"},
    ],
    "code": [
        {"id": "c1", "prompt": "在漏洞查询中，query 拼接进 LIKE 字符串后，数据库会怎样处理输入中的 OR？", "choices": [
            ("syntax", "它与开发者写的 SQL 一起解析，因此可能改变 WHERE 条件。"),
            ("literal", "SQLite 一定会自动把 OR 转义成普通字符。"),
            ("html", "Jinja 会在 SQL 执行前把 OR 删除。"),
        ], "answer": "syntax", "explanation": "字符串拼接先生成完整 SQL 文本，再交给 SQLite 解析。输入中的运算符、引号或注释标记于是能参与 SQL 语法。"},
        {"id": "c2", "prompt": "安全查询里的 `name LIKE ?` 和第二个参数分别表示什么？", "choices": [
            ("bound", "问号是值占位符；匹配字符串通过 execute 的参数序列单独绑定。"),
            ("concat", "问号会把参数文本直接粘贴到 SQL 源码中。"),
            ("comment", "问号表示后面的 SQL 都是注释。"),
        ], "answer": "bound", "explanation": "SQLite 先解析带占位符的固定语句，再把参数作为值绑定。参数里的引号或 OR 不会回到 SQL 解析器中变成语法。"},
    ],
    "fix": [
        {"id": "f1", "prompt": "下面哪项是本实验搜索值的正确修复方式？", "choices": [
            ("params", "保留固定 SQL 结构，并用 `?` 和参数元组传入分类与搜索值。"),
            ("strip", "删除输入中的空格后继续字符串拼接。"),
            ("hide", "只隐藏数据库错误，不改查询构造。"),
        ], "answer": "params", "explanation": "参数化查询让 SQL 语法和数据值分离。去空格或过滤某些字符都容易遗漏编码、语法和数据库差异，隐藏错误也只是减少信息泄漏。"},
        {"id": "f2", "prompt": "使用参数化查询后，还应怎样处理动态排序字段或表名？", "choices": [
            ("allowlist", "这类 SQL 标识符通常不能作为值参数，应从服务端白名单中选择。"),
            ("bind", "把表名放进 `?` 参数就能绑定为 SQL 标识符。"),
            ("client", "让浏览器负责验证即可。"),
        ], "answer": "allowlist", "explanation": "占位符绑定的是数据值，不是表名、列名或关键字。动态标识符应映射到服务端预先定义的允许项，再拼接可信标识符。"},
    ],
}


def vulnerable_product_search(query):
    """漏洞版：供本地实验观察输入如何进入 SQL 语法。仅执行固定商品表的 SELECT。"""
    db = get_db()
    # 漏洞点：category 是固定筛选，但 query 被直接拼进 SQL 字符串。
    # 数据库收到完整字符串后，会把 query 中的引号、OR、注释一起解析。
    sql = "SELECT id, name, category, price FROM products WHERE category = '外设' AND name LIKE '%" + query + "%'"
    # 本实验只读本地虚构商品；execute 不接受多条 SQL 语句。
    try:
        rows = db.execute(sql).fetchall()
    except sqlite3.Error as exc:
        raise SqliQueryError(sql, (), exc) from exc
    return sql, (), rows


def safe_product_search(query):
    """修复版：SQL 结构固定，搜索文本单独绑定为参数值。"""
    db = get_db()
    # 固定语句中只有占位符；用户输入不会成为 SQL 语法。
    sql = "SELECT id, name, category, price FROM products WHERE category = ? AND name LIKE ?"
    # LIKE 的通配符也作为参数值的一部分，而非 SQL 源码的一部分。
    parameters = ("外设", f"%{query}%")
    # sqlite3 在执行时绑定参数，参数内容不会重新参与 SQL 解析。
    try:
        rows = db.execute(sql, parameters).fetchall()
    except sqlite3.Error as exc:
        raise SqliQueryError(sql, parameters, exc) from exc
    return sql, parameters, rows


def process_sqli_submission(step, mode, query):
    """本地 SQL 实验的真实处理函数，供 Flask 路由和代码讲解页共同使用。"""
    # 未知模式一律走安全实现；漏洞实现必须由实验者明确选择。
    selected_mode = "vulnerable" if mode == "vulnerable" else "safe"
    # 查询分支与下方源码展示的是同一组实际运行函数。
    search = vulnerable_product_search if selected_mode == "vulnerable" else safe_product_search
    try:
        sql, parameters, rows = search(query)
        result = {"kind": "rows", "rows": rows, "sql": sql,
                  "parameters": parameters, "message": "查询完成。"}
    except SqliQueryError as exc:
        # 错误仅用于本地课堂观察；生产服务不应向用户返回原始数据库异常。
        result = {"kind": "error", "rows": None, "sql": exc.statement,
                  "parameters": exc.parameters, "message": f"SQLite 本地实验错误：{exc.original}"}
    result["mode"] = selected_mode
    result["step"] = step
    # 挑战检查真实查询结果，不以固定 payload 字符串判断是否完成。
    result["challenge_passed"] = (
        result["kind"] == "rows" and step == "challenge" and selected_mode == "vulnerable"
        and "'" in query and "--" in query
        and [row["id"] for row in result["rows"]] == [1, 4]
    )
    return result


def generate_sqli_quiz():
    """挑战通过后，从原理、代码阅读、修复三个知识点各抽一道题。"""
    return [secrets.choice(SQLI_QUIZ_BANKS[topic]) for topic in ("principle", "code", "fix")]


def _quiz_by_ids(question_ids):
    all_questions = {q["id"]: q for group in SQLI_QUIZ_BANKS.values() for q in group}
    return [all_questions[qid] for qid in question_ids if qid in all_questions]


SQLI_TRACE_FUNCTIONS = {
    "sqli_lab", "_sqli_lab_page", "process_sqli_submission",
    "vulnerable_product_search", "safe_product_search",
}


@contextmanager
def _capture_sqli_execution(route_frame):
    """记录这次请求实际经过的 SQL 教学函数代码行，并在结束时恢复原 trace。"""
    events = []
    previous_global_trace = sys.gettrace()
    previous_route_trace = route_frame.f_trace

    def trace(frame, event, arg):
        if (frame.f_globals.get("__name__") == __name__
                and frame.f_code.co_name in SQLI_TRACE_FUNCTIONS):
            if event == "line":
                events.append({"function": frame.f_code.co_name, "line": frame.f_lineno})
            return trace
        return None

    route_frame.f_trace = trace
    sys.settrace(trace)
    try:
        yield events
    finally:
        sys.settrace(previous_global_trace)
        route_frame.f_trace = previous_route_trace


def _highlight_sqli_line(line, line_number, tokens_by_line):
    """用 Python 自带 tokenizer 为 inspect 读取的真实源码着色。"""
    content = line.rstrip("\r\n")
    pieces = []
    cursor = 0
    for item in tokens_by_line.get(line_number, []):
        start, end, token_type, token_text = item
        if start < cursor or end <= start:
            continue
        pieces.append(str(escape(content[cursor:start])))
        classes = []
        if token_type == tokenize.COMMENT:
            classes.append("syntax-comment")
        elif token_type == tokenize.STRING:
            classes.append("syntax-string")
        elif token_type == tokenize.NUMBER:
            classes.append("syntax-number")
        elif token_type == tokenize.NAME:
            if keyword.iskeyword(token_text):
                classes.append("syntax-keyword")
            elif token_text in {"query", "sql", "parameters", "request", "step", "mode", "rows"}:
                classes.append("syntax-variable")
        elif token_type == tokenize.OP:
            classes.append("syntax-operator")
        token_value = escape(content[start:end])
        if classes:
            pieces.append(f'<span class="{" ".join(classes)}">{token_value}</span>')
        else:
            pieces.append(str(token_value))
        cursor = end
    pieces.append(str(escape(content[cursor:])))
    return Markup("".join(pieces))


def _explain_sqli_source_line(function_name, source_line):
    """给实际源码行准备适合初学者的逐行提示。"""
    stripped = source_line.strip()
    if not stripped:
        return "这是代码排版用的空行，用来分隔不同处理步骤。"
    if stripped.startswith("#"):
        return stripped.lstrip("# ").strip() or "这行是开发者写给阅读代码的人看的注释，不会被 Python 执行。"
    if "request.form.get" in stripped and "query" in stripped:
        return "从当前 HTTP 表单读取 query 字段，并把它保存到名为 query 的 Python 变量中。"
    if "process_sqli_submission(" in stripped:
        return "把实验步骤、所选实现和 query 输入交给实际处理函数。"
    if "search = vulnerable_product_search" in stripped:
        return "根据当前模式选择真正要执行的漏洞版或安全版搜索函数。"
    if "sql =" in stripped and "query" in stripped:
        return "漏洞版把 query 拼入 SQL 字符串；输入中的引号和逻辑符号会成为 SQL 文本的一部分。"
    if "sql =" in stripped:
        return "创建本次数据库查询语句。请观察语句结构是否含有用户输入本身。"
    if "parameters =" in stripped:
        return "把分类和搜索内容放进独立参数序列，SQL 语法与数据值分开保存。"
    if "db.execute" in stripped:
        return "把 SQL 交给本地 SQLite 执行；安全版还会把参数序列作为第二个实参传入。"
    if "fetchall" in stripped:
        return "读取这条 SELECT 查询实际找到的所有行。"
    if "return render_template" in stripped:
        return "Flask 使用刚才得到的查询结果生成 HTML 页面并返回给浏览器。"
    if "request.method" in stripped:
        return "检查这次 HTTP 请求的方法；只有提交表单的 POST 请求才会运行实验。"
    if "return " in stripped:
        return "把当前函数处理后的值交回调用它的上一层代码。"
    if function_name == "sqli_lab":
        return "这是 Flask 路由处理过程中的一步；点击上下行可以继续沿数据流阅读。"
    if function_name == "process_sqli_submission":
        return "这是后端处理函数的一步，负责选择查询实现并整理真实数据库结果。"
    return "这是当前函数实际执行的一行 Python 代码。"


def _make_sqli_source_block(function, title, role):
    actual_function = inspect.unwrap(function)
    source_lines, first_line = inspect.getsourcelines(actual_function)
    tokens_by_line = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO("".join(source_lines)).readline):
            start_row, start_column = token.start
            end_row, end_column = token.end
            if start_row == end_row and token.type not in {
                tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                tokenize.ENDMARKER, tokenize.ENCODING,
            }:
                tokens_by_line.setdefault(start_row, []).append(
                    (start_column, end_column, token.type, token.string)
                )
    except (IndentationError, tokenize.TokenError):
        # 即使解释器版本的 tokenizer 遇到特殊源码，也仍逐字转义展示真实源码。
        tokens_by_line = {}
    lines = []
    for offset, source_line in enumerate(source_lines):
        lines.append({
            "number": first_line + offset,
            "html": _highlight_sqli_line(source_line, offset + 1, tokens_by_line),
            "text": source_line.rstrip("\r\n"),
            "explanation": _explain_sqli_source_line(actual_function.__name__, source_line),
            "id": f"sqli-line-{actual_function.__name__}-{first_line + offset}",
        })
    return {
        "title": title,
        "function": actual_function.__name__,
        "role": role,
        "lines": lines,
    }


def _find_sqli_line(function, contains):
    source_lines, first_line = inspect.getsourcelines(inspect.unwrap(function))
    return next((first_line + index for index, line in enumerate(source_lines)
                 if contains in line), None)


@bp.route("/sqli", methods=("GET", "POST"))
@login_required
def sqli_lab():
    """SQL 注入实验的 Flask 路由入口。"""
    with _capture_sqli_execution(sys._getframe()) as execution_trace:
        return _sqli_lab_page(execution_trace)


def _sqli_lab_page(execution_trace):
    """SQL 注入专属 Flask 路由：解析请求、调用真实查询处理器并渲染实验结果。"""
    step = request.form.get("step", "ordinary")
    if step not in {*SQLI_STEPS, "challenge"}:
        step = "ordinary"
    mode = request.form.get("mode", "vulnerable")
    query = request.form.get("query", "")[:200]
    result = None
    quiz_error = None
    quiz_result = None

    if request.method == "POST" and request.form.get("action") == "quiz":
        questions = _quiz_by_ids(session.get("sqli_quiz_ids", []))
        if not session.get("sqli_challenge_passed") or len(questions) != 3:
            quiz_error = "请先完成独立挑战，系统才会生成本次考核题。"
        else:
            submitted = {question["id"]: request.form.get(question["id"], "") for question in questions}
            if any(answer not in {choice[0] for choice in question["choices"]}
                   for question in questions for answer in (submitted[question["id"]],)):
                quiz_error = "请为三道题各选择一个答案后提交。"
            else:
                review = []
                for question in questions:
                    selected = submitted[question["id"]]
                    correct_choice = next(label for key, label in question["choices"]
                                           if key == question["answer"])
                    selected_choice = next(label for key, label in question["choices"] if key == selected)
                    review.append({**question, "selected": selected,
                                   "selected_text": selected_choice,
                                   "correct_text": correct_choice,
                                   "correct": selected == question["answer"]})
                quiz_result = {"score": sum(item["correct"] for item in review),
                               "total": len(review), "review": review}
                # 复用项目现有完成记录，不建立新的学习进度系统。
                _mark_complete("sqli")
    elif request.method == "POST":
        if step == "challenge":
            mode = request.form.get("mode", "vulnerable")
        result = process_sqli_submission(step, mode, query)
        if result["challenge_passed"]:
            session["sqli_challenge_passed"] = True
            session["sqli_quiz_ids"] = [question["id"] for question in generate_sqli_quiz()]
        elif step != "challenge" and result["mode"] == "safe" and "1=1" in query and not result["rows"]:
            # 保持原 SQL 实验通过修复输入记录完成度的行为兼容。
            _mark_complete("sqli")

    quiz_questions = _quiz_by_ids(session.get("sqli_quiz_ids", [])) if session.get("sqli_challenge_passed") else []
    quiz_questions = [{key: value for key, value in question.items() if key not in {"answer", "explanation"}}
                      for question in quiz_questions]
    request_preview = None
    if request.method == "POST" and request.form.get("action") != "quiz":
        body = urlencode({"action": "experiment", "step": step, "mode": mode, "query": query})
        request_preview = (f"POST {url_for('labs.sqli_lab')} HTTP/1.1\n"
                           "Content-Type: application/x-www-form-urlencoded\n\n" + body)
    selected_search = (vulnerable_product_search if result and result["mode"] == "vulnerable"
                       else safe_product_search)
    source_blocks = [
        _make_sqli_source_block(sqli_lab, "Flask 路由入口", "neutral"),
        _make_sqli_source_block(_sqli_lab_page, "请求处理：读取输入并生成响应", "neutral"),
        _make_sqli_source_block(
            process_sqli_submission, "处理函数：根据模式选择查询实现", "neutral"
        ),
        _make_sqli_source_block(
            vulnerable_product_search, "漏洞版：输入拼进 SQL 文本", "vulnerable"
        ),
        _make_sqli_source_block(
            safe_product_search, "安全版：SQL 与参数分开绑定", "safe"
        ),
    ]
    flow_steps = []
    dynamic_trace = None
    if result and request.form.get("action") != "quiz":
        flow_specs = [
            (_sqli_lab_page, 'if request.method == "POST" and request.form.get("action") == "quiz":',
             "接收 HTTP 请求", "Flask 收到发往本地 /labs/sqli 路由的请求，并检查请求方法和表单动作。"),
            (_sqli_lab_page, 'query = request.form.get("query"', "读取用户输入",
             "Flask 从 request.form 读取 query，并把最多 200 个字符保存到 query 变量。"),
            (_sqli_lab_page, "result = process_sqli_submission(", "调用后端处理函数",
             "路由把实验步骤、实现模式和 query 变量交给实际处理函数。"),
            (selected_search, "sql =", "构造本次 SQL",
             "下面显示的 SQL 来自当前实际选中的查询函数。"),
            (selected_search, "db.execute(sql", "执行本地数据库查询",
             "sqlite3 收到上面的 SQL；安全模式还会单独接收参数序列。"),
            (_sqli_lab_page, "return render_template(", "返回查询结果",
             "Flask 把本次数据库行或错误观察结果渲染进 HTML 响应。"),
        ]
        for function, marker, title, explanation in flow_specs:
            line_number = _find_sqli_line(function, marker)
            if line_number is not None:
                actual_function = inspect.unwrap(function)
                flow_steps.append({
                    "function": actual_function.__name__,
                    "line": line_number,
                    "target": f"sqli-line-{actual_function.__name__}-{line_number}",
                    "title": title,
                    "explanation": explanation,
                })
        dynamic_trace = {
            "input": query,
            "variable": "query",
            "handler": selected_search.__name__,
            "sql": result["sql"],
            "parameters": result["parameters"],
            "kind": result["kind"],
            "row_count": len(result["rows"]) if result["kind"] == "rows" else None,
            "ids": [row["id"] for row in result["rows"]] if result["kind"] == "rows" else [],
        }
    completed = get_db().execute("SELECT 1 FROM completions WHERE user_id=? AND lab_slug='sqli'",
                                 (g.user["id"],)).fetchone() is not None
    return render_template("sqli_lab_teaching.html", lab_info=LABS["sqli"], steps=SQLI_STEPS,
                           step=step, mode=mode, query=query, result=result,
                           request_preview=request_preview, source_blocks=source_blocks,
                           execution_trace=execution_trace, flow_steps=flow_steps,
                           dynamic_trace=dynamic_trace,
                           challenge_unlocked=bool(session.get("sqli_challenge_passed")),
                           quiz_questions=quiz_questions, quiz_error=quiz_error,
                           quiz_result=quiz_result, completed=completed)


XSS_QUIZ_QUESTIONS = (
    {
        "id": "xss_q1",
        "prompt": "如果需求只是把学习者输入显示成普通文字，哪个 DOM API 更合适？",
        "answer": "b",
        "explanation": "textContent 把值作为文本节点处理，不会把其中的标签解释为 HTML。",
        "choices": (
            {"id": "a", "label": "innerHTML，因为浏览器会自动把所有危险标签变安全。",
             "explanation": "错误：innerHTML 会解析 HTML；它本身不是 HTML 清洗器。"},
            {"id": "b", "label": "textContent，因为它把输入放入文本内容而不解析标签。",
             "explanation": "正确：纯文本展示应使用文本 API；如果确实需要富文本，应另做严格白名单清洗。"},
            {"id": "c", "label": "只替换输入中的单引号，再继续使用 innerHTML。",
             "explanation": "错误：过滤单引号没有覆盖 HTML 标签等语法，也不能替代按输出上下文选择安全 API。"},
        ),
    },
    {
        "id": "xss_q2",
        "prompt": "把 `<b>text</b>` 交给 innerHTML 后，哪个判断最准确？",
        "answer": "a",
        "explanation": "浏览器解析出 HTML 元素与执行 JavaScript 是不同阶段；元素是否创建不能单独证明脚本执行。",
        "choices": (
            {"id": "a", "label": "标签可能被解析成元素；这本身不能证明 JavaScript 已执行。",
             "explanation": "正确：HTML 解析、事件发生和处理器执行需要分别观察。"},
            {"id": "b", "label": "只要看到元素，就能确定其中的所有脚本都运行了。",
             "explanation": "错误：解析出元素不等于执行脚本；脚本类型、触发条件和 CSP 都会影响执行。"},
            {"id": "c", "label": "浏览器会把 innerHTML 的所有输入都当作普通文本。",
             "explanation": "错误：innerHTML 会调用 HTML 解析；纯文本应使用 textContent。"},
        ),
    },
    {
        "id": "xss_q3",
        "prompt": "安全预览的 `script-src-attr 'none'` 主要限制什么？",
        "answer": "c",
        "explanation": "script-src-attr 控制内联事件处理器等脚本属性；它不负责阻止 HTML 元素解析，也不能替代安全输出。",
        "choices": (
            {"id": "a", "label": "它会阻止所有 HTML 标签被创建。",
             "explanation": "错误：CSP 的脚本属性指令控制脚本执行，不是 HTML 清洗或标签解析规则。"},
            {"id": "b", "label": "模板脚本上的 nonce 会自动授权 payload 里的 onclick。",
             "explanation": "错误：nonce 授权带 nonce 的可信脚本元素，不会把信任传给事件属性。"},
            {"id": "c", "label": "它会限制内联事件处理器；HTML 是否解析仍由输出 Sink 决定。",
             "explanation": "正确：事件属性限制和 textContent/innerHTML 的解析行为是两种不同机制。"},
        ),
    },
    {
        "id": "xss_q4",
        "prompt": "HttpOnly Cookie 对 XSS 的作用和局限是什么？",
        "answer": "b",
        "explanation": "HttpOnly 防止脚本直接读取该 Cookie 值，但不能阻止 XSS 代码执行，也不能阻止脚本执行其他可用操作。",
        "choices": (
            {"id": "a", "label": "它会阻止浏览器执行页面中的 XSS 脚本。",
             "explanation": "错误：HttpOnly 是 Cookie 属性，不是脚本执行策略。"},
            {"id": "b", "label": "它限制 JavaScript 读取 Cookie，但不能修复 XSS 或阻止其他脚本操作。",
             "explanation": "正确：它减少一种凭据读取风险，不替代安全 DOM API、输出编码或 CSP。"},
            {"id": "c", "label": "它会阻止浏览器在 HTTP 请求中自动发送 Cookie。",
             "explanation": "错误：符合发送条件时浏览器仍会携带 HttpOnly Cookie；HttpOnly 限制的是脚本读取。"},
        ),
    },
    {
        "id": "xss_q5",
        "prompt": "sandbox 只加 `allow-scripts`、不加 `allow-same-origin`，最准确的描述是什么？",
        "answer": "a",
        "explanation": "该配置允许预览脚本运行，但 iframe 保持独立的 opaque origin，不能按普通同源文档访问父页 DOM。",
        "choices": (
            {"id": "a", "label": "脚本可以运行，但 iframe 不获得普通同源访问能力。",
             "explanation": "正确：sandbox 权限彼此独立；allow-scripts 不会自动授予 allow-same-origin。"},
            {"id": "b", "label": "allow-scripts 会让浏览器忽略 sandbox 的其余限制。",
             "explanation": "错误：只添加脚本权限不会自动开放表单、弹窗、同源访问或顶层导航。"},
            {"id": "c", "label": "sandbox 会禁止 iframe 自身发生任何导航。",
             "explanation": "错误：需要区分 iframe 自身导航与父页面顶层导航；sandbox 不等于禁止所有自身导航。"},
        ),
    },
)


def _grade_xss_quiz(form):
    """校验固定选项并生成逐题、逐选项的本次小测结果，不记录学习完成状态。"""
    submitted = {}
    for question in XSS_QUIZ_QUESTIONS:
        choice_id = form.get(question["id"], "")
        allowed_ids = {choice["id"] for choice in question["choices"]}
        if choice_id not in allowed_ids:
            return None, "请为五道题各选择一个有效选项后再提交。"
        submitted[question["id"]] = choice_id

    review = []
    for question in XSS_QUIZ_QUESTIONS:
        answer_id = question["answer"]
        selected_id = submitted[question["id"]]
        choices = []
        answer_label = ""
        selected_label = ""
        for choice in question["choices"]:
            is_correct = choice["id"] == answer_id
            choices.append({**choice, "is_correct": is_correct,
                            "is_selected": choice["id"] == selected_id})
            if is_correct:
                answer_label = choice["label"]
            if choice["id"] == selected_id:
                selected_label = choice["label"]
        review.append({
            "prompt": question["prompt"],
            "selected_label": selected_label,
            "answer_label": answer_label,
            "correct": selected_id == answer_id,
            "explanation": question["explanation"],
            "choices": choices,
        })
    return {"score": sum(item["correct"] for item in review),
            "total": len(review), "review": review}, None


@bp.route("/xss", methods=("GET", "POST"))
@login_required
def xss_lab():
    """XSS 专属教学页；payload 由浏览器直接 POST 到两个隔离预览。"""
    quiz_error = None
    quiz_result = None
    selected_answers = {}
    if request.method == "POST":
        if request.form.get("action") != "xss_quiz":
            abort(400)
        selected_answers = {question["id"]: request.form.get(question["id"], "")
                            for question in XSS_QUIZ_QUESTIONS}
        quiz_result, quiz_error = _grade_xss_quiz(request.form)
    completed = get_db().execute(
        "SELECT 1 FROM completions WHERE user_id=? AND lab_slug='xss'",
        (g.user["id"],),
    ).fetchone() is not None
    return render_template(
        "xss_lab.html", lab_info=LABS["xss"], completed=completed,
        source_sections=_xss_source_sections(), quiz_questions=XSS_QUIZ_QUESTIONS,
        quiz_error=quiz_error, quiz_result=quiz_result,
        selected_answers=selected_answers,
    )


@bp.post("/xss/preview")
@login_required
def xss_preview():
    """接收浏览器 POST 的 payload；仅在隔离 iframe 中解释漏洞版输入。"""
    payload = request.form.get("payload", "")[:500]
    mode = "vulnerable" if request.form.get("mode") == "vulnerable" else "safe"
    if mode == "safe" and payload:
        _mark_complete("xss")
    # 每个预览响应单独生成至少 128 位随机 Nonce；仅传给固定可信模板元素。
    nonce = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    policy_templates = {
        "vulnerable": "default-src 'none'; script-src 'nonce-{nonce}'; script-src-elem 'nonce-{nonce}'; script-src-attr 'unsafe-inline'; style-src 'nonce-{nonce}'; img-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
        "safe": "default-src 'none'; script-src 'nonce-{nonce}'; script-src-elem 'nonce-{nonce}'; script-src-attr 'none'; style-src 'nonce-{nonce}'; img-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
    }
    body = render_template("xss_preview.html", payload=payload, mode=mode, nonce=nonce)
    response = make_response(body)
    response.headers["Content-Security-Policy"] = policy_templates[mode].format(nonce=nonce)
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Cache-Control"] = "no-store"
    return response


_XSS_CODE_VARIABLES = {
    "payload", "mode", "nonce", "request", "response", "body", "frames", "frame", "form",
    "previewForm", "csrfToken", "csrfField", "payloadField", "flowPayload", "flowStatus",
    "submittedModes", "lane", "status", "node", "value", "field", "current_app", "g",
    "session", "policy_templates", "selected_mode", "source_lines", "template_source",
    "app_lines", "token", "content", "lines", "row", "cursor", "target", "lab_info",
}
_XSS_JS_KEYWORDS = {
    "async", "await", "break", "case", "catch", "class", "const", "continue", "default",
    "delete", "do", "else", "export", "extends", "false", "finally", "for", "from",
    "function", "if", "import", "in", "instanceof", "let", "new", "null", "of", "return",
    "super", "switch", "this", "throw", "true", "try", "typeof", "undefined", "var",
    "void", "while", "yield",
}
_XSS_JINJA_KEYWORDS = {"and", "else", "elif", "endif", "endfor", "false", "if", "in", "is", "not", "none", "or", "set", "true"}
_XSS_CODE_PATTERN = re.compile(
    r"(?P<comment>//[^\r\n]*|/\*.*?\*/)|"
    r"(?P<string>'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`)|"
    r"(?P<number>\b(?:0[xX][\da-fA-F]+|\d+(?:\.\d+)?)\b)|"
    r"(?P<identifier>[$A-Za-z_][\w$]*)|"
    r"(?P<operator>===|!==|=>|==|!=|<=|>=|&&|\|\||\?\?|[{}()\[\].,;:=+\-*/%!?<>|&@#])"
)
_XSS_JINJA_START = re.compile(r"\{\{|\{%|\{#")


def _xss_token(text, css_class=None):
    # 文本始终交给 Jinja 自动转义；css_class 只来自下方固定词法分类。
    return {"text": text, "css_class": css_class}


def _xss_code_class(kind, value, text, start, end, language):
    if kind == "comment":
        return "syntax-comment"
    if kind == "string":
        return "syntax-string"
    if kind == "number":
        return "syntax-number"
    if kind == "operator":
        return "syntax-operator"
    if kind != "identifier":
        return None

    keywords = _XSS_JINJA_KEYWORDS if language == "jinja" else _XSS_JS_KEYWORDS
    if language == "python":
        if keyword.iskeyword(value) or value in {"True", "False", "None"}:
            return "syntax-keyword"
    elif value in keywords:
        return "syntax-keyword"

    previous = text[:start].rstrip()
    following = text[end:].lstrip()
    if following.startswith("("):
        return "syntax-function"
    if previous.endswith("."):
        return "syntax-attribute"
    if language == "jinja" and previous.endswith("|"):
        return "syntax-function"
    if language == "css" and following.startswith(":"):
        return "syntax-attribute"
    if value in _XSS_CODE_VARIABLES or value.startswith("$") or language in {"python", "javascript", "jinja"}:
        return "syntax-variable"
    return None


def _xss_highlight_code(text, language):
    tokens = []
    cursor = 0
    for match in _XSS_CODE_PATTERN.finditer(text):
        if match.start() > cursor:
            tokens.append(_xss_token(text[cursor:match.start()]))
        value = match.group()
        css_class = _xss_code_class(match.lastgroup, value, text, match.start(), match.end(), language)
        tokens.append(_xss_token(value, css_class))
        cursor = match.end()
    if cursor < len(text):
        tokens.append(_xss_token(text[cursor:]))
    return tokens


def _xss_jinja_end(text, start):
    opener = text[start:start + 2]
    closer = {"{{": "}}", "{%": "%}", "{#": "#}"}[opener]
    closing = text.find(closer, start + 2)
    return len(text) if closing < 0 else closing + 2


def _xss_highlight_jinja(text, start, end):
    opener = text[start:start + 2]
    if opener == "{#":
        return [_xss_token(text[start:end], "syntax-comment")]
    return [
        _xss_token(opener, "syntax-jinja"),
        *_xss_highlight_code(text[start + 2:end - 2], "jinja"),
        _xss_token(text[end - 2:end], "syntax-jinja"),
    ]


def _xss_highlight_mixed(text, language):
    """高亮 JS/CSS，并识别其中嵌入的 Jinja 表达式或语句。"""
    tokens = []
    cursor = 0
    for match in _XSS_JINJA_START.finditer(text):
        if match.start() < cursor:
            continue
        if match.start() > cursor:
            tokens.extend(_xss_highlight_code(text[cursor:match.start()], language))
        end = _xss_jinja_end(text, match.start())
        tokens.extend(_xss_highlight_jinja(text, match.start(), end))
        cursor = end
    if cursor < len(text):
        tokens.extend(_xss_highlight_code(text[cursor:], language))
    return tokens


def _xss_highlight_python(source_lines):
    """复用 SQLi 模块所用的 Python tokenizer 和 token 颜色类别。"""
    by_line = {}
    try:
        source = "".join(source_lines)
        for item in tokenize.generate_tokens(io.StringIO(source).readline):
            start_row, start_column = item.start
            end_row, end_column = item.end
            if start_row == end_row and item.type not in {
                tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                tokenize.ENDMARKER, tokenize.ENCODING,
            }:
                by_line.setdefault(start_row, []).append(
                    (start_column, end_column, item.type, item.string)
                )
    except (IndentationError, tokenize.TokenError):
        by_line = {}

    result = []
    for row, original in enumerate(source_lines, 1):
        line = original.rstrip("\r\n")
        tokens = []
        cursor = 0
        items = by_line.get(row, [])
        for index, (start, end, token_type, value) in enumerate(items):
            if start < cursor or end <= start:
                continue
            if start > cursor:
                tokens.append(_xss_token(line[cursor:start]))
            if token_type == tokenize.COMMENT:
                css_class = "syntax-comment"
            elif token_type == tokenize.STRING:
                css_class = "syntax-string"
            elif token_type == tokenize.NUMBER:
                css_class = "syntax-number"
            elif token_type == tokenize.OP:
                css_class = "syntax-operator"
            elif token_type == tokenize.NAME:
                next_token = items[index + 1][3] if index + 1 < len(items) else ""
                if keyword.iskeyword(value) or value in {"True", "False", "None"}:
                    css_class = "syntax-keyword"
                elif next_token == "(":
                    css_class = "syntax-function"
                elif line[:start].rstrip().endswith("."):
                    css_class = "syntax-attribute"
                elif value in _XSS_CODE_VARIABLES:
                    css_class = "syntax-variable"
                else:
                    css_class = None
            else:
                css_class = None
            tokens.append(_xss_token(line[start:end], css_class))
            cursor = end
        if cursor < len(line):
            tokens.append(_xss_token(line[cursor:]))
        result.append(tokens)
    return result


def _xss_html_attribute_value(text, start):
    quote = text[start]
    if quote not in {"'", '"'}:
        end = start
        while end < len(text) and not text[end].isspace() and text[end] != ">":
            end += 1
        return [_xss_token(text[start:end], "syntax-string")], end

    tokens = [_xss_token(quote, "syntax-string")]
    cursor = start + 1
    while cursor < len(text):
        jinja = _XSS_JINJA_START.search(text, cursor)
        quote_end = text.find(quote, cursor)
        if quote_end < 0:
            tokens.append(_xss_token(text[cursor:], "syntax-string"))
            return tokens, len(text)
        if jinja and jinja.start() < quote_end:
            if jinja.start() > cursor:
                tokens.append(_xss_token(text[cursor:jinja.start()], "syntax-string"))
            end = _xss_jinja_end(text, jinja.start())
            tokens.extend(_xss_highlight_jinja(text, jinja.start(), end))
            cursor = end
        else:
            if quote_end > cursor:
                tokens.append(_xss_token(text[cursor:quote_end], "syntax-string"))
            tokens.append(_xss_token(quote, "syntax-string"))
            return tokens, quote_end + 1
    return tokens, len(text)


def _xss_highlight_tag(text, start):
    if text.startswith("<!", start):
        end = text.find(">", start)
        end = len(text) if end < 0 else end + 1
        return [_xss_token(text[start:end], "syntax-tag")], end
    opening = re.match(r"</?([A-Za-z][\w:.-]*)", text[start:])
    if not opening:
        return None
    name_start = start + opening.start(1)
    cursor = start + opening.end()
    tokens = [_xss_token(text[start:name_start], "syntax-tag"),
              _xss_token(opening.group(1), "syntax-tag")]
    while cursor < len(text):
        if text.startswith("/>", cursor):
            tokens.append(_xss_token("/>", "syntax-tag"))
            return tokens, cursor + 2
        if text[cursor] == ">":
            tokens.append(_xss_token(">", "syntax-tag"))
            return tokens, cursor + 1
        if text[cursor].isspace():
            end = cursor + 1
            while end < len(text) and text[end].isspace():
                end += 1
            tokens.append(_xss_token(text[cursor:end]))
            cursor = end
            continue
        jinja = _XSS_JINJA_START.match(text, cursor)
        if jinja:
            end = _xss_jinja_end(text, cursor)
            tokens.extend(_xss_highlight_jinja(text, cursor, end))
            cursor = end
            continue
        attribute = re.match(r"[A-Za-z_:][\w:.-]*", text[cursor:])
        if not attribute:
            tokens.append(_xss_token(text[cursor], "syntax-operator"))
            cursor += 1
            continue
        tokens.append(_xss_token(attribute.group(), "syntax-attribute"))
        cursor += attribute.end()
        spaces = re.match(r"\s+", text[cursor:])
        if spaces:
            tokens.append(_xss_token(spaces.group()))
            cursor += spaces.end()
        if cursor < len(text) and text[cursor] == "=":
            tokens.append(_xss_token("=", "syntax-operator"))
            cursor += 1
            spaces = re.match(r"\s+", text[cursor:])
            if spaces:
                tokens.append(_xss_token(spaces.group()))
                cursor += spaces.end()
            value_tokens, cursor = _xss_html_attribute_value(text, cursor)
            tokens.extend(value_tokens)
    return tokens, cursor


def _xss_highlight_html(text):
    tokens = []
    cursor = 0
    while cursor < len(text):
        if text.startswith("<!--", cursor):
            end = text.find("-->", cursor + 4)
            end = len(text) if end < 0 else end + 3
            tokens.append(_xss_token(text[cursor:end], "syntax-comment"))
            cursor = end
            continue
        jinja = _XSS_JINJA_START.match(text, cursor)
        if jinja:
            end = _xss_jinja_end(text, cursor)
            tokens.extend(_xss_highlight_jinja(text, cursor, end))
            cursor = end
            continue
        if text[cursor] == "<":
            tag = _xss_highlight_tag(text, cursor)
            if tag:
                tag_tokens, cursor = tag
                tokens.extend(tag_tokens)
                continue
        next_jinja = _XSS_JINJA_START.search(text, cursor)
        next_tag = text.find("<", cursor + 1) if text[cursor] == "<" else text.find("<", cursor)
        positions = [position for position in (next_jinja.start() if next_jinja else -1, next_tag)
                     if position >= 0]
        end = min(positions) if positions else len(text)
        if end <= cursor:
            end = cursor + 1
        tokens.append(_xss_token(text[cursor:end]))
        cursor = end
    return tokens


def _xss_highlight_template(source_lines):
    result = []
    context = "html"
    for original in source_lines:
        line = original.rstrip("\r\n")
        if context == "html":
            tokens = _xss_highlight_html(line)
            if re.search(r"<script\b", line, re.IGNORECASE) and not re.search(r"</script\s*>", line, re.IGNORECASE):
                context = "javascript"
            elif re.search(r"<style\b", line, re.IGNORECASE) and not re.search(r"</style\s*>", line, re.IGNORECASE):
                context = "css"
        else:
            closing_tag = "script" if context == "javascript" else "style"
            closing = re.search(rf"</{closing_tag}\s*>", line, re.IGNORECASE)
            lexer = "javascript" if context == "javascript" else "css"
            if closing:
                tokens = _xss_highlight_mixed(line[:closing.start()], lexer)
                tokens.extend(_xss_highlight_html(line[closing.start():]))
                context = "html"
            else:
                tokens = _xss_highlight_mixed(line, lexer)
        result.append(tokens)
    return result


def _xss_highlight_source(source_lines, language):
    if language == "python":
        return _xss_highlight_python(source_lines)
    if language == "javascript":
        return [_xss_highlight_mixed(line.rstrip("\r\n"), "javascript") for line in source_lines]
    if language == "html-jinja":
        return _xss_highlight_template(source_lines)
    return [[_xss_token(line.rstrip("\r\n"))] for line in source_lines]


def _make_xss_source_section(title, path, explanation, source_lines, first_line, language):
    """从固定来源生成 token；模板自动转义 token 文本，源码片段不使用 Markup。"""
    source_text = [source_line.rstrip("\r\n") for source_line in source_lines]
    highlighted_lines = _xss_highlight_source(source_lines, language)
    lines = []
    for offset, text in enumerate(source_text):
        lines.append({
            "number": first_line + offset,
            "text": text,
            "tokens": highlighted_lines[offset],
        })
    return {
        "title": title,
        "path": path,
        "start_line": first_line,
        "end_line": first_line + len(lines) - 1,
        "explanation": explanation,
        "lines": lines,
    }


def _xss_unavailable_source_section(title, path):
    return {
        "title": title,
        "path": path,
        "start_line": None,
        "end_line": None,
        "explanation": "当前运行环境无法读取这个固定源码片段；XSS 实验本身仍可使用。",
        "lines": [],
    }


def _xss_source_sections():
    """仅读取三个固定白名单来源中的 XSS 代码片段。"""
    sections = []

    try:
        # 用固定模块文件的 AST 行号包含注册和登录装饰器，仍直接展示真实源码。
        with current_app.open_resource("labs.py", mode="r", encoding="utf-8") as source_file:
            route_source = source_file.read()
        route_module = ast.parse(route_source, filename="webseclab/labs.py")
        route_node = next(
            node for node in ast.walk(route_module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "xss_preview"
        )
        if route_node.end_lineno is None:
            raise StopIteration
        route_first_line = min(
            [decorator.lineno for decorator in route_node.decorator_list]
            or [route_node.lineno]
        )
        route_lines = route_source.splitlines()[route_first_line - 1:route_node.end_lineno]
        sections.append(_make_xss_source_section(
            "Flask 预览路由",
            "webseclab/labs.py",
            "此真实源码片段包含 @bp.post 路由注册、@login_required 登录保护和 xss_preview() 处理函数。函数读取并限制 payload，归一化 mode，为当前响应生成 Nonce、选择固定 CSP，再把数据交给预览模板。",
            route_lines,
            route_first_line,
            "python",
        ))
    except (OSError, UnicodeError, SyntaxError, TypeError, StopIteration):
        sections.append(_xss_unavailable_source_section(
            "Flask 预览路由", "webseclab/labs.py"
        ))

    try:
        with current_app.open_resource("static/app.js", mode="r", encoding="utf-8") as source_file:
            app_lines = source_file.read().splitlines()
        js_start_marker = "document.addEventListener('submit', (event) => {"
        js_status_marker = "if (status) status.textContent = '同一份输入已分别以 POST 提交到漏洞预览和安全预览。';"
        js_start = next(index for index, line in enumerate(app_lines)
                        if line.strip() == js_start_marker)
        js_status = next(index for index in range(js_start, len(app_lines))
                         if app_lines[index].strip() == js_status_marker)
        js_end = next(index for index in range(js_status + 1, len(app_lines))
                      if app_lines[index].strip() == "});")
        sections.append(_make_xss_source_section(
            "浏览器双 POST 提交",
            "webseclab/static/app.js",
            "此处理器从输入框读取最多 500 字符，遍历两个预览 frame，并为每个 frame 构造独立 POST 表单。payload 放在表单字段中，mode 和 target 来自各自 iframe；没有把 payload 拼进 JavaScript 源码或 URL。",
            app_lines[js_start:js_end + 1],
            js_start + 1,
            "javascript",
        ))
    except (OSError, UnicodeError, StopIteration):
        sections.append(_xss_unavailable_source_section(
            "浏览器双 POST 提交", "webseclab/static/app.js"
        ))

    try:
        template_source, _, _ = current_app.jinja_env.loader.get_source(
            current_app.jinja_env, "xss_preview.html"
        )
        sections.append(_make_xss_source_section(
            "预览模板：数据传递与 DOM Sink",
            "webseclab/templates/xss_preview.html",
            "Jinja 将 payload 放在自动转义的 data-payload 属性中。可信模板脚本从 dataset 取回字符串，再按服务端选定的 mode 进入 innerHTML 或 textContent。Nonce 只出现在固定的 style 和 script 元素上。",
            template_source.splitlines(),
            1,
            "html-jinja",
        ))
    except (OSError, TypeError, TemplateNotFound):
        sections.append(_xss_unavailable_source_section(
            "预览模板：数据传递与 DOM Sink",
            "webseclab/templates/xss_preview.html",
        ))
    return sections


@bp.route("/<slug>", methods=("GET", "POST"))
@login_required
def lab(slug):
    if slug not in LABS:
        abort(404)
    result = None
    query = request.form.get("query", "")
    mode = request.form.get("mode", "safe")
    record_id = request.form.get("record_id", "101")
    target = request.form.get("target", "http://lab.example.test/public/status")
    if request.method == "POST":
        if slug == "idor":
            records = {
                "101": {"id": "101", "owner": g.user["username"], "title": "我的靶场笔记", "body": "只用于学习的虚构内容。"},
                "102": {"id": "102", "owner": "other-learner（虚构）", "title": "另一位学员的私密笔记", "body": "模拟敏感内容：LAB-ONLY-42。"},
            }
            rec = records.get(record_id)
            if not rec:
                result = {"kind": "error", "message": "记录不存在。"}
            elif mode == "vulnerable":
                result = {"kind": "record", "record": rec, "message": "演示模式按 ID 直接返回对象。"}
                if rec["owner"] != g.user["username"]:
                    _mark_complete(slug)
            elif rec["owner"] != g.user["username"]:
                result = {"kind": "error", "message": "访问被拒绝：该记录不属于当前用户。"}
                _mark_complete(slug)
            else:
                result = {"kind": "record", "record": rec, "message": "已验证当前用户对记录的所有权。"}
        elif slug == "upload":
            file = request.files.get("file")
            filename = file.filename if file else ""
            ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            if mode == "vulnerable":
                result = {"kind": "info", "message": f"宽松规则会接受该名称（风险演示）：{filename or '（空文件名）'}。文件内容未读取、未落盘。"}
            else:
                safe_name = secure_filename(filename)
                signature_ok = False
                if file and ext in UPLOAD_SIGNATURES:
                    header = file.stream.read(16)
                    signature_ok = any(header.startswith(sig) for sig in UPLOAD_SIGNATURES[ext])
                if not safe_name or "." not in safe_name or ext not in UPLOAD_ALLOWLIST or not signature_ok:
                    result = {"kind": "error", "message": "拒绝：需使用有效文件名、允许的图片扩展名，并匹配 PNG/JPEG/GIF 文件签名。未保存文件。"}
                    if filename:
                        _mark_complete(slug)
                else:
                    result = {"kind": "success", "message": f"校验通过：{safe_name}，文件签名与扩展名匹配。演示站未保存文件。"}
        elif slug == "ssrf":
            normalized = target.strip()
            try:
                parsed = urlparse(normalized)
                parsed_port = parsed.port
            except ValueError:
                parsed = None
                parsed_port = -1
            if mode == "vulnerable":
                # 故意不进行目标校验，但只查虚构的字典；绝无网络客户端或 socket。
                simulated = MOCK_ENDPOINTS.get(normalized, "模拟外部响应：未连接网络，靶场没有发出请求。")
                result = {"kind": "info", "message": simulated}
                if parsed and parsed.hostname in {"127.0.0.1", "169.254.169.254", "localhost"}:
                    _mark_complete(slug)
            else:
                if (parsed and parsed.scheme == "http" and parsed.hostname == "lab.example.test"
                        and parsed.path == "/public/status" and parsed_port is None
                        and parsed.username is None and parsed.password is None
                        and not parsed.query and not parsed.fragment):
                    result = {"kind": "success", "message": MOCK_ENDPOINTS["http://lab.example.test/public/status"]}
                else:
                    result = {"kind": "error", "message": "拒绝：目标不在固定靶场白名单。未发生网络访问。"}
                    _mark_complete(slug)
    completed = get_db().execute("SELECT 1 FROM completions WHERE user_id=? AND lab_slug=?",
                                 (g.user["id"], slug)).fetchone() is not None
    return render_template("lab.html", slug=slug, lab_info=LABS[slug], result=result, query=query,
                           mode=mode, record_id=record_id, target=target,
                           completed=completed)
