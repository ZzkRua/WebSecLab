"""SSRF 本地字典模拟实验模块（零真实网络请求）。"""
from urllib.parse import urlparse

from .catalog import _mark_complete

MOCK_ENDPOINTS = {
    "http://lab.example.test/public/status": "模拟公开状态：靶场正常。",
    "http://127.0.0.1/admin": "模拟本机管理信息（虚构）：training-only。",
    "http://169.254.169.254/latest/meta-data/": "模拟云元数据（虚构）：不含真实凭据。",
}


def handle_ssrf(mode, target):
    """处理 SSRF 模拟目标校验请求。"""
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
        if parsed and parsed.hostname in {"127.0.0.1", "169.254.169.254", "localhost"}:
            _mark_complete("ssrf")
        return {"kind": "info", "message": simulated}

    if (parsed and parsed.scheme == "http" and parsed.hostname == "lab.example.test"
            and parsed.path == "/public/status" and parsed_port is None
            and parsed.username is None and parsed.password is None
            and not parsed.query and not parsed.fragment):
        return {"kind": "success", "message": MOCK_ENDPOINTS["http://lab.example.test/public/status"]}

    _mark_complete("ssrf")
    return {"kind": "error", "message": "拒绝：目标不在固定靶场白名单。未发生网络访问。"}
