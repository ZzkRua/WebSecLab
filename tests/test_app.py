"""WebSecLab 本地功能与安全边界回归测试。"""
import base64
import io
import json
import os
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from webseclab import create_app
from webseclab.db import get_db, init_db
from webseclab.labs import SQLI_QUIZ_BANKS, SQLI_QUIZ_QUESTIONS, XSS_QUIZ_QUESTIONS, _xss_source_sections


class XssPreviewHTMLParser(HTMLParser):
    """提取预览模板中的 Nonce 标签和 payload 容器属性。"""

    def __init__(self):
        super().__init__()
        self.nonce_elements = []
        self.output_attributes = {}
        self.iframe_sandboxes = []
        self.inline_event_handlers = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "nonce" in attributes:
            self.nonce_elements.append((tag, attributes["nonce"]))
        if tag == "div" and attributes.get("id") == "output":
            self.output_attributes = attributes
        if tag == "iframe":
            self.iframe_sandboxes.append(attributes.get("sandbox", ""))
        for name in attributes:
            if name.lower().startswith("on"):
                self.inline_event_handlers.append((tag, name.lower()))


class WebSecLabTests(unittest.TestCase):
    GLOBAL_CSP = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'self'"
    )

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": os.path.join(self.temp_dir.name, "test.sqlite3"),
        })
        with self.app.app_context():
            init_db()
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf(self):
        with self.client.session_transaction() as session:
            return session.get("csrf_token", "")

    def assert_xss_preview_csp(self, response, mode):
        """校验完整预览策略，避免仅凭部分字符串通过。"""
        headers = response.headers.getlist("Content-Security-Policy")
        self.assertEqual(len(headers), 1, "预览响应应仅有一条专用 CSP")
        directives = {}
        for directive in headers[0].split(";"):
            tokens = directive.strip().split()
            self.assertTrue(tokens, "CSP 中不应有空指令")
            name, *sources = tokens
            self.assertNotIn(name, directives, f"CSP 指令重复：{name}")
            directives[name] = sources

        nonce_sources = directives.get("script-src", [])
        self.assertEqual(len(nonce_sources), 1)
        nonce_source = nonce_sources[0]
        self.assertTrue(nonce_source.startswith("'nonce-") and nonce_source.endswith("'"))
        nonce = nonce_source[len("'nonce-"):-1]
        self.assertGreaterEqual(len(base64.b64decode(nonce, validate=True)), 16)

        expected = {
            "default-src": ["'none'"],
            "script-src": [f"'nonce-{nonce}'"],
            "script-src-elem": [f"'nonce-{nonce}'"],
            "script-src-attr": ["'unsafe-inline'" if mode == "vulnerable" else "'none'"],
            "style-src": [f"'nonce-{nonce}'"],
            "img-src": ["'none'"],
            "connect-src": ["'none'"],
            "frame-src": ["'none'"],
            "object-src": ["'none'"],
            "base-uri": ["'none'"],
            "form-action": ["'none'"],
            "frame-ancestors": ["'self'"],
        }
        self.assertEqual(directives, expected)
        return nonce

    def assert_xss_preview_markup(self, response, nonce, payload):
        parser = XssPreviewHTMLParser()
        parser.feed(response.get_data(as_text=True))
        self.assertCountEqual(parser.nonce_elements, [("script", nonce), ("style", nonce)])
        self.assertEqual(parser.output_attributes.get("data-payload"), payload)
        self.assertNotIn("nonce", parser.output_attributes)

    def register_and_login(self, username="learner"):
        self.client.get("/register")  # 建立匿名会话中的 CSRF token
        token = self.csrf()
        response = self.client.post("/register", data={
            "csrf_token": token, "username": username, "password": "a-strong-test-password"
        }, follow_redirects=True)
        self.assertIn("登录 WebSecLab".encode(), response.data)
        self.client.get("/login")
        token = self.csrf()
        response = self.client.post("/login", data={
            "csrf_token": token, "username": username, "password": "a-strong-test-password"
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        return response

    def post_lab(self, slug, **data):
        data["csrf_token"] = self.csrf()
        return self.client.post(f"/labs/{slug}", data=data)

    def test_registration_login_logout_and_authentication(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.register_and_login()
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        response = self.client.post("/logout", data={"csrf_token": self.csrf()}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_csrf_is_required_even_without_first_get(self):
        response = self.client.post("/register", data={"username": "learner", "password": "a-strong-test-password"})
        self.assertEqual(response.status_code, 400)

    def test_sql_injection_demo_and_parameterized_fix(self):
        self.register_and_login()
        payload = "' OR 1=1 --"
        vulnerable = self.post_lab("sqli", mode="vulnerable", query=payload)
        fixed = self.post_lab("sqli", mode="safe", query=payload)
        self.assertIn(b"<td>4</td>", vulnerable.data)
        self.assertIn(b"empty-row", fixed.data)

    def test_sql_dynamic_trace_shows_actual_apple_flow_and_bound_value(self):
        self.register_and_login()
        initial = self.client.get("/labs/sqli")
        self.assertIn(b'data-value="Apple"', initial.data)
        self.assertIn(b'name="query" maxlength="200" value=""', initial.data)
        self.assertIn(b"/static/sqli.css", initial.data)

        vulnerable = self.post_lab(
            "sqli", action="experiment", step="ordinary", mode="vulnerable", query="Apple"
        )
        self.assertIn(b'class="sqli-input-value">Apple</strong>', vulnerable.data)
        self.assertIn(b"name LIKE &#39;%Apple%&#39;", vulnerable.data)
        self.assertIn(b"vulnerable_product_search", vulnerable.data)
        self.assertIn(b"sqli-code-vulnerable-line is-traced", vulnerable.data)
        self.assertIn(b"is-current", vulnerable.data)
        self.assertIn("本次真实执行流程".encode(), vulnerable.data)
        self.assertIn("返回查询结果".encode(), vulnerable.data)

        safe = self.post_lab(
            "sqli", action="experiment", step="ordinary", mode="safe", query="Apple"
        )
        self.assertIn(b"sqli-code-safe-line", safe.data)
        self.assertIn(b"name LIKE ?", safe.data)
        self.assertIn(b"%Apple%", safe.data)
        self.assertIn(b"query", safe.data)
        self.assertNotIn(b"name LIKE &#39;%Apple%&#39;", safe.data)

    def test_sql_injection_steps_execute_real_queries_and_show_source(self):
        self.register_and_login()
        page = self.client.get("/labs/sqli")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"def vulnerable_product_search", page.data)
        self.assertIn("漏洞点".encode(), page.data)
        self.assertIn(b"/labs/sqli", page.data)

        ordinary = self.post_lab("sqli", action="experiment", step="ordinary", mode="vulnerable", query="键盘")
        self.assertIn("本次实际返回 1 条记录".encode(), ordinary.data)
        self.assertIn("练习键盘".encode(), ordinary.data)
        self.assertIn(b"query=%E9%94%AE%E7%9B%98", ordinary.data)

        injected = self.post_lab("sqli", action="experiment", step="bypass", mode="vulnerable", query="' OR 1=1 --")
        self.assertIn("本次实际返回 4 条记录".encode(), injected.data)
        self.assertIn("本地开发板".encode(), injected.data)

        fixed = self.post_lab("sqli", action="experiment", step="bypass", mode="safe", query="' OR 1=1 --")
        self.assertIn("本次实际返回 0 条记录".encode(), fixed.data)
        self.assertIn(b"name LIKE ?", fixed.data)
        self.assertIn("绑定参数".encode(), fixed.data)

        quote_error = self.post_lab("sqli", action="experiment", step="syntax", mode="vulnerable", query="'")
        self.assertIn(b"response-error", quote_error.data)
        self.assertIn("SQLite 本地实验错误".encode(), quote_error.data)
        with self.app.app_context():
            count = get_db().execute("SELECT COUNT(*) FROM products").fetchone()[0]
        self.assertEqual(count, 4)

    def test_sql_challenge_generates_three_topic_questions_and_reviews_answers(self):
        self.register_and_login()
        initial = self.client.get("/labs/sqli")
        self.assertEqual(initial.status_code, 200)
        self.assertIn("基础知识小测".encode(), initial.data)
        self.assertEqual(len(SQLI_QUIZ_QUESTIONS), 5)
        for question in SQLI_QUIZ_QUESTIONS:
            self.assertIn(f'name="{question["id"]}"'.encode(), initial.data)

        challenge = self.post_lab(
            "sqli", action="experiment", step="challenge", mode="vulnerable",
            query="' OR 'x'='x' AND category='外设' --",
        )
        self.assertIn("挑战通过".encode(), challenge.data)

        answers = {"csrf_token": self.csrf(), "action": "quiz"}
        for question in SQLI_QUIZ_QUESTIONS:
            answers[question["id"]] = question["answer"]
        review = self.client.post("/labs/sqli", data=answers)
        self.assertIn("本次得分".encode(), review.data)
        self.assertIn(b"5 / 5", review.data)
        self.assertIn("参考答案".encode(), review.data)
        self.assertIn("解析：".encode(), review.data)
        self.assertIn("已完成".encode(), self.client.get("/labs/sqli").data)

    def test_sql_challenge_rejects_wrong_result_set_and_quiz_validates_answers(self):
        self.register_and_login()
        response = self.post_lab(
            "sqli", action="experiment", step="challenge", mode="vulnerable", query="' OR 1=1 --"
        )
        self.assertIn("本次实际返回 4 条记录".encode(), response.data)
        self.assertIn("还没有通过挑战".encode(), response.data)
        self.assertNotIn("挑战通过".encode(), response.data)

        missing = self.client.post("/labs/sqli", data={
            "csrf_token": self.csrf(), "action": "quiz",
        })
        self.assertEqual(missing.status_code, 200)
        self.assertIn("请为五道题各选择一个有效选项后再提交".encode(), missing.data)
        self.assertNotIn("本次得分".encode(), missing.data)

        invalid = self.client.post("/labs/sqli", data={
            "csrf_token": self.csrf(), "action": "quiz",
            **{question["id"]: question["answer"] for question in SQLI_QUIZ_QUESTIONS},
            SQLI_QUIZ_QUESTIONS[0]["id"]: "invalid-option",
        })
        self.assertEqual(invalid.status_code, 200)
        self.assertIn("请为五道题各选择一个有效选项后再提交".encode(), invalid.data)
        self.assertNotIn("本次得分".encode(), invalid.data)

    def test_idor_access_control_and_completion(self):
        self.register_and_login()
        insecure = self.post_lab("idor", mode="vulnerable", record_id="102")
        protected = self.post_lab("idor", mode="safe", record_id="102")
        self.assertIn("LAB-ONLY-42".encode(), insecure.data)
        self.assertIn(b"result-error", protected.data)
        self.assertIn(b"completed-pill", protected.data)

    def test_ssrf_is_simulated_and_allowlisted(self):
        self.register_and_login()
        internal = self.post_lab("ssrf", mode="vulnerable", target="http://127.0.0.1/admin")
        blocked = self.post_lab("ssrf", mode="safe", target="http://127.0.0.1/admin")
        self.assertIn(b"result-info", internal.data)
        self.assertIn(b"result-error", blocked.data)
        malformed = self.post_lab("ssrf", mode="safe", target="http://lab.example.test:not-a-port/public/status")
        self.assertIn(b"result-error", malformed.data)
        credentials = self.post_lab("ssrf", mode="safe", target="http://learner@lab.example.test/public/status")
        self.assertIn(b"result-error", credentials.data)
        approved = self.post_lab("ssrf", mode="safe", target="http://lab.example.test/public/status")
        self.assertIn(b"result-success", approved.data)

    def test_upload_checks_filename_and_never_stores_bytes(self):
        self.register_and_login()
        bad = self.client.post("/labs/upload", data={
            "csrf_token": self.csrf(), "mode": "safe", "file": (io.BytesIO(b"not really an executable"), "payload.exe")
        }, content_type="multipart/form-data")
        self.assertIn(b"result-error", bad.data)
        good = self.client.post("/labs/upload", data={
            "csrf_token": self.csrf(), "mode": "safe", "file": (io.BytesIO(b"\x89PNG\r\n\x1a\nexample"), "photo.png")
        }, content_type="multipart/form-data")
        self.assertIn(b"result-success", good.data)
        spoofed = self.client.post("/labs/upload", data={
            "csrf_token": self.csrf(), "mode": "safe", "file": (io.BytesIO(b"not an image"), "photo.png")
        }, content_type="multipart/form-data")
        self.assertIn(b"result-error", spoofed.data)

    def test_xss_page_and_preview_require_login(self):
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 302)
        self.assertIn("/login", page.headers["Location"])

        self.client.get("/login")
        preview = self.client.post("/labs/xss/preview", data={
            "csrf_token": self.csrf(), "mode": "safe", "payload": "hello"
        })
        self.assertEqual(preview.status_code, 302)
        self.assertIn("/login", preview.headers["Location"])
        self.assertEqual(preview.headers["Content-Security-Policy"], self.GLOBAL_CSP)

        quiz = self.client.post("/labs/xss", data={
            "csrf_token": self.csrf(), "action": "xss_quiz",
        })
        self.assertEqual(quiz.status_code, 302)
        self.assertIn("/login", quiz.headers["Location"])

    def test_xss_page_has_two_separate_post_targets_and_preserves_sandbox(self):
        self.register_and_login()
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 200)
        self.assertIn("同时比较两种输出".encode(), page.data)
        page_parser = XssPreviewHTMLParser()
        page_parser.feed(page.get_data(as_text=True))
        self.assertEqual(len(page_parser.iframe_sandboxes), 2)
        self.assertEqual(page_parser.iframe_sandboxes, ["allow-scripts", "allow-scripts"])
        self.assertIn(b'data-xss-preview-mode="vulnerable"', page.data)
        self.assertIn(b'data-xss-preview-mode="safe"', page.data)
        self.assertEqual(page.data.count(b'sandbox="allow-scripts"'), 2)
        for sandbox in page_parser.iframe_sandboxes:
            self.assertNotIn("allow-same-origin", sandbox)
            self.assertNotIn("allow-forms", sandbox)
            self.assertNotIn("allow-popups", sandbox)
        self.assertIn(b'action="/labs/xss/preview"', page.data)
        self.assertIn(b'src="about:blank"', page.data)
        self.assertNotIn(b'action="/labs/xss/preview?', page.data)
        self.assertNotIn(b"/labs/xss/preview?", page.data)

        # Flask 测试客户端不执行浏览器脚本；这里只检查前端确实为两个 frame
        # 使用同一个 payload 值构造独立 POST 表单，并分别设置 mode 和 target。
        script = self.client.get("/static/app.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn(b"const payload = payloadField.value.slice(0, 500)", script.data)
        self.assertIn(b"frames.forEach((frame)", script.data)
        self.assertIn(b"['mode', frame.dataset.xssPreviewMode]", script.data)
        self.assertIn(b"['payload', payload]", script.data)
        self.assertIn(b"previewForm.method = 'post'", script.data)
        self.assertIn(b"previewForm.target = frame.name", script.data)
        script.close()

    def test_xss_experiment_two_explains_independent_csp_probe_and_image_behavior(self):
        self.register_and_login()
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        for marker in (
            "实验一 · HTML 解析与纯文本输出",
            "固定 onclick CSP 探针",
            "图片 onerror 事件示例",
            'data-value="&lt;b&gt;browser-check&lt;/b&gt;"',
            'data-value="hello"',
            "onerror",
            "元素是否创建、图片是否加载失败并触发 error、处理器是否执行",
            "CSP 可以限制内联事件处理器，但不能替代安全 DOM API",
            "数据流与源码：Source → Track → Sink",
        ):
            self.assertIn(marker, html)
        self.assertLess(html.index("data-xss-form"), html.index("experiment-steps"))
        self.assertLess(html.index("experiment-steps"), html.index("xss-preview-grid"))
        self.assertNotIn("实验三：Source", html)

    def test_xss_quiz_waits_until_submission_then_scores_and_explains_each_choice(self):
        self.register_and_login()
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 200)
        self.assertIn("基础知识小测".encode(), page.data)
        for question in XSS_QUIZ_QUESTIONS:
            self.assertIn(f'name="{question["id"]}"'.encode(), page.data)
            for choice in question["choices"]:
                self.assertNotIn(choice["explanation"].encode(), page.data)
        self.assertNotIn(b"xss-quiz-result", page.data)
        self.assertNotIn("正确答案：".encode(), page.data)
        self.assertNotIn(b"<textarea", page.data)
        self.assertNotIn(b"data-xss-challenge-submit", page.data)
        self.assertIn(b'data-xss-audit-toggle aria-expanded="false" aria-controls="xss-audit-answer"', page.data)
        self.assertIn(b'<div class="xss-audit-answer" id="xss-audit-answer" hidden>', page.data)
        self.assertEqual(page.data.count(b'<details class="xss-thought-item">'), 3)
        script = self.client.get("/static/app.js")
        self.assertIn(b"answer.hidden = expanded", script.data)
        self.assertIn(b"toggle.setAttribute('aria-expanded', String(!expanded))", script.data)
        script.close()

        correct_answers = {question["id"]: question["answer"] for question in XSS_QUIZ_QUESTIONS}
        response = self.client.post("/labs/xss", data={
            "csrf_token": self.csrf(), "action": "xss_quiz", **correct_answers
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("本次小测：5 / 5 题".encode(), response.data)
        self.assertIn("不代表已经掌握 XSS，也不代表“学习已验收”".encode(), response.data)
        for question in XSS_QUIZ_QUESTIONS:
            for choice in question["choices"]:
                self.assertIn(choice["explanation"].encode(), response.data)
        with self.app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM completions WHERE lab_slug='xss'"
            ).fetchone()[0]
        self.assertEqual(count, 0, "知识小测不应写入学习完成状态")

    def test_xss_quiz_scores_wrong_answers_and_rejects_incomplete_submission(self):
        self.register_and_login()
        all_wrong = {}
        for question in XSS_QUIZ_QUESTIONS:
            wrong_choice = next(choice for choice in question["choices"]
                                if choice["id"] != question["answer"])
            all_wrong[question["id"]] = wrong_choice["id"]
        response = self.client.post("/labs/xss", data={
            "csrf_token": self.csrf(), "action": "xss_quiz", **all_wrong
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("本次小测：0 / 5 题".encode(), response.data)
        self.assertIn("你的错误选择".encode(), response.data)

        correct_answers = {question["id"]: question["answer"]
                           for question in XSS_QUIZ_QUESTIONS}
        invalid_answers = dict(correct_answers)
        invalid_answers[XSS_QUIZ_QUESTIONS[0]["id"]] = "invalid-choice"
        invalid = self.client.post("/labs/xss", data={
            "csrf_token": self.csrf(), "action": "xss_quiz", **invalid_answers
        })
        self.assertEqual(invalid.status_code, 200)
        self.assertIn("请为五道题各选择一个有效选项后再提交".encode(), invalid.data)
        self.assertNotIn("本次小测：".encode(), invalid.data)

        missing_answers = dict(correct_answers)
        missing_answers.pop(XSS_QUIZ_QUESTIONS[-1]["id"])
        incomplete = self.client.post("/labs/xss", data={
            "csrf_token": self.csrf(), "action": "xss_quiz", **missing_answers
        })
        self.assertEqual(incomplete.status_code, 200)
        self.assertIn("请为五道题各选择一个有效选项后再提交".encode(), incomplete.data)
        self.assertNotIn("本次小测：".encode(), incomplete.data)

    def test_xss_quiz_requires_valid_csrf_token(self):
        self.register_and_login()
        answers = {question["id"]: question["answer"]
                   for question in XSS_QUIZ_QUESTIONS}

        missing_token = self.client.post("/labs/xss", data={
            "action": "xss_quiz", **answers
        })
        self.assertEqual(missing_token.status_code, 400)
        self.assertIn("请求无法通过安全校验".encode(), missing_token.data)
        self.assertNotIn("本次小测：".encode(), missing_token.data)

        invalid_token = self.client.post("/labs/xss", data={
            "csrf_token": "not-the-session-token", "action": "xss_quiz", **answers
        })
        self.assertEqual(invalid_token.status_code, 400)
        self.assertIn("请求无法通过安全校验".encode(), invalid_token.data)
        self.assertNotIn("本次小测：".encode(), invalid_token.data)

    def test_xss_source_sections_match_whitelisted_files_and_current_lines(self):
        self.register_and_login()
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 200)
        # 预览模板源码作为文本展示，经 Jinja 自动转义，而不是插入页面 DOM。
        self.assertIn(b'class="syntax-tag">&lt;', page.data)
        self.assertNotIn(b'<html lang="zh-CN" data-mode="{{ mode }}">', page.data)

        with self.app.app_context():
            sections = _xss_source_sections()

        project_root = Path(__file__).resolve().parents[1]
        expected_paths = {
            "Flask 预览路由": "webseclab/labs/xss.py",
            "浏览器双 POST 提交": "webseclab/static/app.js",
            "预览模板：数据传递与 DOM Sink": "webseclab/templates/xss_preview.html",
        }
        self.assertEqual({section["title"] for section in sections}, set(expected_paths))

        sections_by_title = {section["title"]: section for section in sections}
        for title, relative_path in expected_paths.items():
            with self.subTest(section=title):
                section = sections_by_title[title]
                self.assertEqual(section["path"], relative_path)
                source_path = project_root / relative_path
                self.assertTrue(source_path.is_file())
                actual_lines = source_path.read_text(encoding="utf-8").splitlines()
                self.assertIsInstance(section["start_line"], int)
                self.assertIsInstance(section["end_line"], int)
                self.assertGreaterEqual(section["start_line"], 1)
                self.assertLessEqual(section["start_line"], section["end_line"])
                self.assertLessEqual(section["end_line"], len(actual_lines))

                displayed_lines = section["lines"]
                self.assertEqual(
                    [line["number"] for line in displayed_lines],
                    list(range(section["start_line"], section["end_line"] + 1)),
                )
                displayed_text = [line["text"] for line in displayed_lines]
                self.assertEqual(
                    displayed_text,
                    actual_lines[section["start_line"] - 1:section["end_line"]],
                )
                for line in displayed_lines:
                    token_text = "".join(token["text"] for token in line["tokens"])
                    self.assertEqual(token_text, line["text"])

        route_text = "\n".join(
            line["text"] for line in sections_by_title["Flask 预览路由"]["lines"]
        )
        self.assertIn('@bp.post("/xss/preview")', route_text)
        self.assertIn("@login_required", route_text)
        self.assertIn("def xss_preview():", route_text)
        self.assertIn('request.form.get("payload", "")[:500]', route_text)
        self.assertIn("policy_templates[mode].format(nonce=nonce)", route_text)

        javascript_text = "\n".join(
            line["text"] for line in sections_by_title["浏览器双 POST 提交"]["lines"]
        )
        for marker in (
            "document.addEventListener('submit', (event) => {",
            "const payload = payloadField.value.slice(0, 500);",
            "previewForm.method = 'post';",
            "previewForm.target = frame.name;",
            "previewForm.submit();",
            "if (status) status.textContent = '同一份输入已分别以 POST 提交到漏洞预览和安全预览。';",
        ):
            self.assertIn(marker, javascript_text)

        template_text = "\n".join(
            line["text"]
            for line in sections_by_title["预览模板：数据传递与 DOM Sink"]["lines"]
        )
        for marker in (
            'id="output" data-payload="{{ payload }}"',
            "const payload = node.dataset.payload;",
            "node.innerHTML=payload;",
            "node.textContent=payload;",
        ):
            self.assertIn(marker, template_text)

    def test_xss_csp_probe_reports_only_execution_or_matching_violation_evidence(self):
        self.register_and_login()
        for mode in ("vulnerable", "safe"):
            with self.subTest(mode=mode):
                response = self.client.post("/labs/xss/preview", data={
                    "csrf_token": self.csrf(), "mode": mode, "payload": "<b>check</b>"
                })
                self.assertEqual(response.status_code, 200)
                self.assert_xss_preview_csp(response, mode)
                preview_parser = XssPreviewHTMLParser()
                preview_parser.feed(response.get_data(as_text=True))
                self.assertEqual(preview_parser.inline_event_handlers, [("button", "onclick")])
                self.assertLess(
                    response.data.index(b"addEventListener('securitypolicyviolation'"),
                    response.data.index(b'<button type="button" data-csp-probe'),
                )
                self.assertIn(b'data-csp-probe onclick=', response.data)
                self.assertIn(b"this.nextElementSibling.dataset.probeState='executed'", response.data)
                self.assertIn(b"effectiveDirective || event.violatedDirective", response.data)
                self.assertIn(b"directive !== 'script-src-attr'", response.data)
                self.assertIn(b"!event.isTrusted", response.data)
                self.assertIn(b"target.matches('body > section.csp-probe > button[data-csp-probe]')", response.data)
                self.assertIn(b"target === probeButton || target === document", response.data)
                self.assertIn(b"probeAttrViolationObserved = true", response.data)
                self.assertIn(b"if (probeClicked) showBlocked()", response.data)
                self.assertIn(b"document.documentElement.dataset.mode === 'safe' && probeAttrViolationObserved", response.data)
                self.assertIn(b"document.documentElement.dataset.mode !== 'safe'", response.data)
                self.assertIn(b"status.dataset.probeState = 'blocked'", response.data)
                self.assertIn(b"status.dataset.probeState = 'unknown'", response.data)
                self.assertIn("没有观察到执行标记或匹配的 script-src-attr 违规证据".encode(), response.data)
                self.assertNotIn(b"parent.", response.data)
                self.assertNotIn(b"postMessage", response.data)
                self.assertIn(b"node.innerHTML=payload;" if mode == "vulnerable"
                              else b"node.textContent=payload;", response.data)

    def test_xss_preview_reads_post_body_for_both_modes_and_never_uses_payload_url(self):
        self.register_and_login()
        payload = "<img src=x onerror=alert(1)>"
        for mode, sink in (("vulnerable", b"node.innerHTML=payload;"),
                           ("safe", b"node.textContent=payload;")):
            preview = self.client.post("/labs/xss/preview", data={
                "csrf_token": self.csrf(), "mode": mode, "payload": payload
            })
            self.assertEqual(preview.status_code, 200)
            self.assertIn(sink, preview.data)
            self.assertIn(b"data-payload=\"&lt;img src=x onerror=alert(1)&gt;\"", preview.data)
            self.assertEqual(preview.headers["Cache-Control"], "no-store")
            nonce = self.assert_xss_preview_csp(preview, mode)
            self.assert_xss_preview_markup(preview, nonce, payload)
            self.assertEqual(preview.headers["X-Frame-Options"], "SAMEORIGIN")
            self.assertNotIn("payload", preview.request.path)
            self.assertNotIn("payload=", preview.request.query_string.decode())

        old_get = self.client.get("/labs/xss/preview?mode=safe&payload=should-not-be-read")
        self.assertEqual(old_get.status_code, 405)

    def test_xss_preview_generates_fresh_nonces_for_each_response(self):
        self.register_and_login()
        payload = '<img nonce="payload-provided" src=x onerror="localMarker()">'
        nonces = []
        for mode in ("vulnerable", "vulnerable", "safe", "safe"):
            response = self.client.post("/labs/xss/preview", data={
                "csrf_token": self.csrf(), "mode": mode, "payload": payload
            })
            self.assertEqual(response.status_code, 200)
            nonce = self.assert_xss_preview_csp(response, mode)
            self.assert_xss_preview_markup(response, nonce, payload)
            self.assertNotIn(nonce, response.request.url)
            self.assertNotIn(nonce, payload)
            self.assertNotIn("payload=", response.request.query_string.decode())
            nonces.append(nonce)
        self.assertEqual(len(set(nonces)), len(nonces))

    def test_xss_preview_invalid_mode_defaults_to_safe_and_truncates_input(self):
        self.register_and_login()
        payload = "A" * 501
        preview = self.client.post("/labs/xss/preview", data={
            "csrf_token": self.csrf(), "mode": "unexpected", "payload": payload
        })
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b"node.textContent=payload;", preview.data)
        self.assertNotIn(b"node.innerHTML=payload;", preview.data)
        self.assertIn(b'data-payload="' + (b"A" * 500) + b'"', preview.data)
        self.assertNotIn(b"A" * 501, preview.data)
        self.assertEqual(preview.headers["Cache-Control"], "no-store")
        nonce = self.assert_xss_preview_csp(preview, "safe")
        self.assert_xss_preview_markup(preview, nonce, "A" * 500)

    def test_xss_preview_post_requires_csrf_and_safe_run_records_only_completion(self):
        self.register_and_login()
        rejected = self.client.post("/labs/xss/preview", data={"mode": "safe", "payload": "x"})
        self.assertEqual(rejected.status_code, 400)
        self.assertEqual(rejected.headers["Content-Security-Policy"], self.GLOBAL_CSP)

        vulnerable = self.client.post("/labs/xss/preview", data={
            "csrf_token": self.csrf(), "mode": "vulnerable", "payload": "<b>x</b>"
        })
        self.assertEqual(vulnerable.status_code, 200)
        with self.app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM completions WHERE lab_slug='xss'"
            ).fetchone()[0]
        self.assertEqual(count, 0)

        safe = self.client.post("/labs/xss/preview", data={
            "csrf_token": self.csrf(), "mode": "safe", "payload": "<b>x</b>"
        })
        self.assertEqual(safe.status_code, 200)
        with self.app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM completions WHERE lab_slug='xss'"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_other_lab_routes_and_existing_templates_still_render(self):
        self.register_and_login()
        for path in ("/labs/sqli", "/labs/idor", "/labs/upload", "/labs/ssrf"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["Content-Security-Policy"], self.GLOBAL_CSP)
                self.assertEqual(response.headers["X-Frame-Options"], "SAMEORIGIN")
                self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                if path == "/labs/sqli":
                    self.assertIn(b"sqli-page", response.data)
                else:
                    self.assertIn(b"lab-columns", response.data)

    def test_user_report_is_private_and_exportable(self):
        self.register_and_login()
        self.post_lab("sqli", mode="safe", query="' OR 1=1 --")
        response = self.client.get("/report/download/json")
        report = json.loads(response.data)
        self.assertEqual(report["username"], "learner")
        self.assertEqual(report["summary"]["completed"], 1)
        self.assertEqual(self.client.get("/report/download/csv").status_code, 200)

    def test_admin_route_requires_admin_role(self):
        self.register_and_login()
        self.assertEqual(self.client.get("/admin").status_code, 403)
        with self.app.app_context():
            get_db().execute("UPDATE users SET role='admin' WHERE username='learner'")
            get_db().commit()
        self.assertEqual(self.client.get("/admin").status_code, 200)

    def test_admin_cli_creates_admin_account(self):
        with patch("webseclab.db.click.prompt", return_value="a-strong-admin-password"):
            with self.app.app_context():
                result = CliRunner().invoke(self.app.cli, ["create-admin", "lab_admin"])
        self.assertEqual(result.exit_code, 0, result.output)
        with self.app.app_context():
            role = get_db().execute("SELECT role FROM users WHERE username='lab_admin'").fetchone()["role"]
        self.assertEqual(role, "admin")

    def test_security_headers_and_lab_list(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["Content-Security-Policy"], self.GLOBAL_CSP)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("SQL 注入".encode(), response.data)

    def test_xss_lab_uses_global_csp_and_preview_does_not_stack_it(self):
        self.register_and_login()
        page = self.client.get("/labs/xss")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["Content-Security-Policy"], self.GLOBAL_CSP)

        preview = self.client.post("/labs/xss/preview", data={
            "csrf_token": self.csrf(), "mode": "safe", "payload": "plain text"
        })
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(len(preview.headers.getlist("Content-Security-Policy")), 1)
        self.assert_xss_preview_csp(preview, "safe")

    def test_default_secret_key_is_random_when_env_not_set(self):
        env_without_secret = {k: v for k, v in os.environ.items() if k != "WEBSECLAB_SECRET"}
        with patch.dict(os.environ, env_without_secret, clear=True):
            app_one = create_app({"TESTING": True, "DATABASE": os.path.join(self.temp_dir.name, "a.sqlite3")})
            app_two = create_app({"TESTING": True, "DATABASE": os.path.join(self.temp_dir.name, "b.sqlite3")})
        self.assertNotEqual(app_one.config["SECRET_KEY"], "dev-only-change-me")
        self.assertNotEqual(app_two.config["SECRET_KEY"], "dev-only-change-me")
        self.assertGreaterEqual(len(app_one.config["SECRET_KEY"]), 64)
        self.assertNotEqual(app_one.config["SECRET_KEY"], app_two.config["SECRET_KEY"])

    def test_login_blocks_open_redirect_variants_and_allows_safe_paths(self):
        self.client.get("/register")
        self.client.post("/register", data={
            "csrf_token": self.csrf(), "username": "redirect_tester", "password": "a-strong-test-password"
        })
        unsafe_targets = [
            "//evil.com",
            "/\\evil.com",
            "https://evil.com/phish",
            "///evil.com",
            "javascript:alert(1)",
            "/dashboard\r\nX-Injected:1",
        ]
        for bad_target in unsafe_targets:
            with self.subTest(next_url=bad_target):
                self.client.get("/login")
                response = self.client.post(
                    "/login",
                    query_string={"next": bad_target},
                    data={
                        "csrf_token": self.csrf(),
                        "username": "redirect_tester",
                        "password": "a-strong-test-password",
                    },
                )
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers["Location"], "/dashboard")
                self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.client.get("/login")
        safe_response = self.client.post(
            "/login",
            query_string={"next": "/labs/sqli"},
            data={
                "csrf_token": self.csrf(),
                "username": "redirect_tester",
                "password": "a-strong-test-password",
            },
        )
        self.assertEqual(safe_response.status_code, 302)
        self.assertEqual(safe_response.headers["Location"], "/labs/sqli")

    def test_sqli_and_xss_share_unified_five_step_layout_and_audit_sections(self):
        self.register_and_login()
        sqli_page = self.client.get("/labs/sqli")
        xss_page = self.client.get("/labs/xss")
        for page in (sqli_page, xss_page):
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"lab-unified", page.data)
            for marker in (
                "01", "02", "03", "04", "05", "独立验收区",
                "A · 独立实战挑战", "B · 基础知识小测", "C · 陌生代码审计", "D · 开放式思考题",
            ):
                self.assertIn(marker.encode(), page.data)
            self.assertEqual(page.data.count(b'<details class="xss-thought-item">'), 3)
            self.assertEqual(page.data.count(b"sqli-guide-card"), 3)
            for tag in ("目的", "操作", "观察"):
                self.assertIn(f'"lab-guide-tag">{tag}<'.encode(), page.data)

        self.assertEqual(sqli_page.data.count(b'<details class="sqli-code-card'), 5)
        self.assertNotIn(b'class="sqli-code-card sqli-code-neutral" open', sqli_page.data)
        self.assertNotIn(b'class="sqli-code-card sqli-code-vulnerable" open', sqli_page.data)
        self.assertNotIn(b'class="sqli-code-card sqli-code-safe" open', sqli_page.data)
        self.assertIn(b'data-audit-toggle aria-expanded="false" aria-controls="sqli-audit-answer"', sqli_page.data)
        self.assertIn(b'<div class="xss-audit-answer" id="sqli-audit-answer" hidden>', sqli_page.data)
        self.assertIn("反射型".encode(), xss_page.data)
        self.assertIn("存储型".encode(), xss_page.data)
        self.assertIn("DOM 型".encode(), xss_page.data)
        self.assertNotIn(b"<textarea", xss_page.data)
        self.assertNotIn(b"data-xss-challenge-submit", xss_page.data)

    def test_xss_js_context_challenge_static_validation(self):
        self.register_and_login()
        for valid_payload in ('"; alert(1);//', '"+alert(1)+"'):
            with self.subTest(valid_payload=valid_payload):
                resp = self.client.post("/labs/xss", data={
                    "csrf_token": self.csrf(),
                    "action": "xss_challenge",
                    "challenge_input": valid_payload,
                })
                self.assertEqual(resp.status_code, 200)
                self.assertIn("挑战通过".encode(), resp.data)

        for invalid_payload in ("alert(1)", '" alert(1)', '//"; alert(1)', '"; alert(1)'):
            with self.subTest(invalid_payload=invalid_payload):
                resp = self.client.post("/labs/xss", data={
                    "csrf_token": self.csrf(),
                    "action": "xss_challenge",
                    "challenge_input": invalid_payload,
                })
                self.assertEqual(resp.status_code, 200)
                self.assertIn("还没有通过挑战".encode(), resp.data)
                self.assertNotIn("挑战通过".encode(), resp.data)

        bad_csrf = self.client.post("/labs/xss", data={
            "csrf_token": "invalid-token",
            "action": "xss_challenge",
            "challenge_input": '"; alert(1);//',
        })
        self.assertEqual(bad_csrf.status_code, 400)
        with self.app.app_context():
            count = get_db().execute("SELECT COUNT(*) FROM completions WHERE lab_slug='xss'").fetchone()[0]
        self.assertEqual(count, 0, "JS 上下文静态挑战不应写入完成状态")


if __name__ == "__main__":
    unittest.main()
