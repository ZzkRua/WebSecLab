"""共享的真实源码读取与安全语法高亮工具。"""
import io
import keyword
import re
import tokenize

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
        "explanation": "当前运行环境无法读取这个固定源码片段；实验本身仍可使用。",
        "lines": [],
    }
