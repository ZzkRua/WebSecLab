"""SQL 注入本地教学实验模块。"""
import inspect
import io
import keyword
import secrets
import sqlite3
import sys
import tokenize
from contextlib import contextmanager
from urllib.parse import urlencode

from flask import g, render_template, request, session, url_for
from markupsafe import Markup, escape

from ..auth import login_required
from ..db import get_db
from . import bp
from .catalog import LABS, _mark_complete


class SqliQueryError(RuntimeError):
    """携带实际 SQL 语句的本地实验异常，便于展示语法错误的成因。"""

    def __init__(self, statement, parameters, original):
        self.statement = statement
        self.parameters = parameters
        self.original = original
        super().__init__(str(original))


SQLI_STEPS = {
    "ordinary": {
        "title": "实验一 · 正常查询对照",
        "purpose": "建立正常请求的基线，看输入如何完整流经后端代码。",
        "action": "先填入 Apple 提交，再改输 键盘 提交对比。",
        "observe": "Apple 返回 0 条、键盘 返回 1 条，并可在下方 03 区看到真实 SQL 与执行路径。",
        "example": "Apple",
    },
    "bypass": {
        "title": "实验二 · 恒真条件绕过",
        "purpose": "验证字符串拼接下，输入如何改写 WHERE 筛选条件。",
        "action": "填入示例后，先后在「漏洞版」和「安全版」各提交一次。",
        "observe": "漏洞版绕过名称筛选返回全部 4 条商品；安全版当普通文字处理，返回 0 条。",
        "example": "' OR 1=1 --",
    },
    "syntax": {
        "title": "实验三 · 单引号语法探测",
        "purpose": "理解为什么渗透测试常先用单引号探测注入点。",
        "action": "填入单个单引号，先后在「漏洞版」和「安全版」各提交一次。",
        "observe": "漏洞版因引号未闭合报 SQLite 语法错误；安全版不报错，仅作普通字符搜索。",
        "example": "'",
    },
}

SQLI_QUIZ_BANKS = {
    "principle": [
        {
            "id": "p1",
            "prompt": "这个实验中的 SQL 注入根因是什么？",
            "choices": [
                ("syntax", "用户输入被拼进 SQL 文本，数据库把其中一部分当成语法解析。"),
                ("network", "Flask 自动把每个请求转发到了外部网站。"),
                ("encoding", "HTML 模板把商品名称显示成了文字。"),
            ],
            "answer": "syntax",
            "explanation": "漏洞出现在 SQL 构造阶段。输入进入 SQL 字符串后，数据库解析的是一条被用户内容改变过的语句。HTML 输出编码解决的是浏览器上下文问题，不能修复 SQL 注入。",
        },
        {
            "id": "p2",
            "prompt": "为什么只在前端限制特殊字符不能作为 SQL 注入的主要修复？",
            "choices": [
                ("client", "客户端校验可被绕过；服务器仍必须把输入作为数据绑定。"),
                ("quotes", "因为所有引号都会自动变成 SQL 注释。"),
                ("sqlite", "因为 SQLite 不支持 WHERE 子句。"),
            ],
            "answer": "client",
            "explanation": "攻击者可以直接构造 HTTP 请求，绕过浏览器脚本。服务端应使用参数化查询，把 SQL 结构与参数值分开；业务校验可以补充，但不能替代参数绑定。",
        },
    ],
    "code": [
        {
            "id": "c1",
            "prompt": "在漏洞查询中，query 拼接进 LIKE 字符串后，数据库会怎样处理输入中的 OR？",
            "choices": [
                ("syntax", "它与开发者写的 SQL 一起解析，因此可能改变 WHERE 条件。"),
                ("literal", "SQLite 一定会自动把 OR 转义成普通字符。"),
                ("html", "Jinja 会在 SQL 执行前把 OR 删除。"),
            ],
            "answer": "syntax",
            "explanation": "字符串拼接先生成完整 SQL 文本，再交给 SQLite 解析。输入中的运算符、引号或注释标记于是能参与 SQL 语法。",
        },
        {
            "id": "c2",
            "prompt": "安全查询里的 `name LIKE ?` 和第二个参数分别表示什么？",
            "choices": [
                ("bound", "问号是值占位符；匹配字符串通过 execute 的参数序列单独绑定。"),
                ("concat", "问号会把参数文本直接粘贴到 SQL 源码中。"),
                ("comment", "问号表示后面的 SQL 都是注释。"),
            ],
            "answer": "bound",
            "explanation": "SQLite 先解析带占位符的固定语句，再把参数作为值绑定。参数里的引号或 OR 不会回到 SQL 解析器中变成语法。",
        },
    ],
    "fix": [
        {
            "id": "f1",
            "prompt": "下面哪项是本实验搜索值的正确修复方式？",
            "choices": [
                ("params", "保留固定 SQL 结构，并用 `?` 和参数元组传入分类与搜索值。"),
                ("strip", "删除输入中的空格后继续字符串拼接。"),
                ("hide", "只隐藏数据库错误，不改查询构造。"),
            ],
            "answer": "params",
            "explanation": "参数化查询让 SQL 语法和数据值分离。去空格或过滤某些字符都容易遗漏编码、语法和数据库差异，隐藏错误也只是减少信息泄漏。",
        },
        {
            "id": "f2",
            "prompt": "使用参数化查询后，还应怎样处理动态排序字段或表名？",
            "choices": [
                ("allowlist", "这类 SQL 标识符通常不能作为值参数，应从服务端白名单中选择。"),
                ("bind", "把表名放进 `?` 参数就能绑定为 SQL 标识符。"),
                ("client", "让浏览器负责验证即可。"),
            ],
            "answer": "allowlist",
            "explanation": "占位符绑定的是数据值，不是表名、列名或关键字。动态标识符应映射到服务端预先定义的允许项，再拼接可信标识符。",
        },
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
    """从原理、代码阅读、修复三个知识点各抽一道题。"""
    return [secrets.choice(SQLI_QUIZ_BANKS[topic]) for topic in ("principle", "code", "fix")]


_SQLI_BANK_BY_ID = {q["id"]: q for group in SQLI_QUIZ_BANKS.values() for q in group}
SQLI_QUIZ_QUESTIONS = tuple(
    _SQLI_BANK_BY_ID[qid] for qid in ("p1", "p2", "c1", "f1", "f2")
)


def _quiz_by_ids(question_ids):
    return [_SQLI_BANK_BY_ID[qid] for qid in question_ids if qid in _SQLI_BANK_BY_ID]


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
    selected_answers = {}

    questions = SQLI_QUIZ_QUESTIONS

    if request.method == "POST" and request.form.get("action") == "quiz":
        submitted = {question["id"]: request.form.get(question["id"], "") for question in questions}
        selected_answers = dict(submitted)
        if any(answer not in {choice[0] for choice in question["choices"]}
               for question in questions for answer in (submitted[question["id"]],)):
            quiz_error = "请为五道题各选择一个有效选项后再提交。"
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
            _mark_complete("sqli")
        elif step != "challenge" and result["mode"] == "safe" and "1=1" in query and not result["rows"]:
            # 保持原 SQL 实验通过修复输入记录完成度的行为兼容。
            _mark_complete("sqli")

    experiment_query = "" if step == "challenge" else query
    challenge_query = query if step == "challenge" else ""
    quiz_questions = [{key: value for key, value in question.items() if key not in {"answer", "explanation"}}
                      for question in questions]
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
                           step=step, mode=mode, query=query,
                           experiment_query=experiment_query, challenge_query=challenge_query,
                           result=result, request_preview=request_preview,
                           source_blocks=source_blocks, execution_trace=execution_trace,
                           flow_steps=flow_steps, dynamic_trace=dynamic_trace,
                           challenge_passed=bool(session.get("sqli_challenge_passed")),
                           quiz_questions=quiz_questions, quiz_error=quiz_error,
                           quiz_result=quiz_result, selected_answers=selected_answers,
                           completed=completed)
