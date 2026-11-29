"""文件上传本地校验模拟实验模块（不持久化、不执行文件）。"""
from werkzeug.utils import secure_filename

from .catalog import _mark_complete

UPLOAD_ALLOWLIST = {"png", "jpg", "jpeg", "gif"}
UPLOAD_SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
}


def handle_upload(mode, file):
    """处理文件上传名称与图片签名校验（不保存文件）。"""
    filename = file.filename if file else ""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if mode == "vulnerable":
        return {"kind": "info", "message": f"宽松规则会接受该名称（风险演示）：{filename or '（空文件名）'}。文件内容未读取、未落盘。"}

    safe_name = secure_filename(filename)
    signature_ok = False
    if file and ext in UPLOAD_SIGNATURES:
        header = file.stream.read(16)
        signature_ok = any(header.startswith(sig) for sig in UPLOAD_SIGNATURES[ext])
    if not safe_name or "." not in safe_name or ext not in UPLOAD_ALLOWLIST or not signature_ok:
        if filename:
            _mark_complete("upload")
        return {"kind": "error", "message": "拒绝：需使用有效文件名、允许的图片扩展名，并匹配 PNG/JPEG/GIF 文件签名。未保存文件。"}
    return {"kind": "success", "message": f"校验通过：{safe_name}，文件签名与扩展名匹配。演示站未保存文件。"}
