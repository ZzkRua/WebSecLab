"""跨站脚本（XSS）本地隔离教学与 CSP 预览模块。"""
import ast
import base64
import re
import secrets

from flask import abort, current_app, g, make_response, render_template, request
from jinja2.exceptions import TemplateNotFound

from ..auth import login_required
from ..db import get_db
from . import bp
from .catalog import LABS, _mark_complete
from .source_viewer import _make_xss_source_section, _xss_unavailable_source_section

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


def _evaluate_xss_challenge(raw_input):
    """对 JS 字符串上下文闭合挑战做纯静态语法结构校验，绝不执行用户输入。"""
    text = (raw_input or "").strip()
    preview = f'const nick = "{text}";'
    if not text:
        return {"passed": False, "message": "还没有通过挑战：请先输入你构造的片段。", "preview": preview}
    if "\n" in text or "\r" in text or '"' not in text:
        return {"passed": False, "message": "还没有通过挑战：缺少用于闭合模板双引号的字符，或包含换行。", "preview": preview}

    after_quote = text.split('"', 1)[1]
    comment_match = re.search(r"//|/\*", after_quote)
    before_comment = after_quote[:comment_match.start()] if comment_match else after_quote
    call_match = re.match(r"^\s*(?:;|[+\-,]|&&|\|\|)\s*alert\s*\(\s*1\s*\)", before_comment)
    if not call_match:
        return {
            "passed": False,
            "message": "还没有通过挑战：闭合引号后需接有效的 JS 分隔符并调用 alert(1)。",
            "preview": preview,
        }

    rest_after_call = after_quote[call_match.end():]
    tail_comment = re.search(r"//|/\*", rest_after_call)
    if tail_comment:
        between = rest_after_call[:tail_comment.start()]
        if re.fullmatch(r"\s*;?\s*", between):
            return {
                "passed": True,
                "message": "挑战通过：你成功闭合了双引号上下文、插入了 alert(1)，并用注释处理了末尾残留引号。",
                "preview": preview,
            }
    if re.fullmatch(r'\s*(?:[+\-,;]|&&|\|\|)?\s*"[^"]*', rest_after_call):
        return {
            "passed": True,
            "message": "挑战通过：你成功闭合了双引号上下文、插入了 alert(1)，并重新配对了末尾残留引号。",
            "preview": preview,
        }
    return {
        "passed": False,
        "message": "还没有通过挑战：alert(1) 之后还需要用注释或配对引号消除末尾残留的双引号，否则会产生语法错误。",
        "preview": preview,
    }


@bp.route("/xss", methods=("GET", "POST"))
@login_required
def xss_lab():
    """XSS 专属教学页；payload 由浏览器直接 POST 到两个隔离预览。"""
    quiz_error = None
    quiz_result = None
    selected_answers = {}
    challenge_input = ""
    challenge_result = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "xss_quiz":
            selected_answers = {question["id"]: request.form.get(question["id"], "")
                                for question in XSS_QUIZ_QUESTIONS}
            quiz_result, quiz_error = _grade_xss_quiz(request.form)
        elif action == "xss_challenge":
            challenge_input = request.form.get("challenge_input", "")[:200]
            challenge_result = _evaluate_xss_challenge(challenge_input)
        else:
            abort(400)
    completed = get_db().execute(
        "SELECT 1 FROM completions WHERE user_id=? AND lab_slug='xss'",
        (g.user["id"],),
    ).fetchone() is not None
    return render_template(
        "xss_lab.html", lab_info=LABS["xss"], completed=completed,
        source_sections=_xss_source_sections(), quiz_questions=XSS_QUIZ_QUESTIONS,
        quiz_error=quiz_error, quiz_result=quiz_result,
        selected_answers=selected_answers,
        challenge_input=challenge_input, challenge_result=challenge_result,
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


def _xss_source_sections():
    """仅读取三个固定白名单来源中的 XSS 代码片段。"""
    sections = []

    try:
        # 用固定模块文件的 AST 行号包含注册和登录装饰器，仍直接展示真实源码。
        with current_app.open_resource("labs/xss.py", mode="r", encoding="utf-8") as source_file:
            route_source = source_file.read()
        route_module = ast.parse(route_source, filename="webseclab/labs/xss.py")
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
            "webseclab/labs/xss.py",
            "此真实源码片段包含 @bp.post 路由注册、@login_required 登录保护和 xss_preview() 处理函数。函数读取并限制 payload，归一化 mode，为当前响应生成 Nonce、选择固定 CSP，再把数据交给预览模板。",
            route_lines,
            route_first_line,
            "python",
        ))
    except (OSError, UnicodeError, SyntaxError, TypeError, StopIteration):
        sections.append(_xss_unavailable_source_section(
            "Flask 预览路由", "webseclab/labs/xss.py"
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
