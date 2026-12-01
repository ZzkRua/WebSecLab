"""本地开发启动入口。默认只绑定回环地址。"""
import os

from app import app

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)

