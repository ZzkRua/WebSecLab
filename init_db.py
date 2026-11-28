"""初始化默认数据库：python init_db.py"""
from app import app
from webseclab.db import init_db

with app.app_context():
    init_db()
print("数据库初始化完成。")

