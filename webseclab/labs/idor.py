"""越权访问（IDOR）本地模拟实验模块（第 2 周将升级为真实 SQLite 权限矩阵）。"""
from flask import g

from .catalog import _mark_complete


def handle_idor(mode, record_id):
    """处理 IDOR 模拟读取请求。"""
    records = {
        "101": {"id": "101", "owner": g.user["username"], "title": "我的靶场笔记", "body": "只用于学习的虚构内容。"},
        "102": {"id": "102", "owner": "other-learner（虚构）", "title": "另一位学员的私密笔记", "body": "模拟敏感内容：LAB-ONLY-42。"},
    }
    rec = records.get(record_id)
    if not rec:
        return {"kind": "error", "message": "记录不存在。"}
    if mode == "vulnerable":
        if rec["owner"] != g.user["username"]:
            _mark_complete("idor")
        return {"kind": "record", "record": rec, "message": "演示模式按 ID 直接返回对象。"}
    if rec["owner"] != g.user["username"]:
        _mark_complete("idor")
        return {"kind": "error", "message": "访问被拒绝：该记录不属于当前用户。"}
    return {"kind": "record", "record": rec, "message": "已验证当前用户对记录的所有权。"}
