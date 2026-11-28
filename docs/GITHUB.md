# WebSecLab

**一句话介绍：**一个使用 Flask 和 SQLite 构建的中文 Web 安全学习靶场，提供五种本地漏洞演示、安全修复对比和个人学习报告。

## GitHub About 建议

- Description：`Chinese local Web security learning lab built with Flask and SQLite`
- Topics：`flask` `sqlite` `web-security` `security-lab` `xss` `sql-injection` `idor` `ssrf` `education`

## 项目亮点

- 注册、登录、CSRF 防护和基于角色的权限控制。
- SQL 注入、XSS、IDOR、文件上传和 SSRF 交互实验。
- 每个实验包含原理、检测方法、修复方法与前后对比。
- 用户进度与 JSON/CSV 报告。
- 实验受限于本地虚构数据；不扫描、不访问任何真实目标。
- 提供 Windows 和 Linux 本地运行说明及自动化测试。

## 快速预览

```bash
python -m pip install -r requirements.txt
python init_db.py
python run.py
```

打开 `http://127.0.0.1:5000` 并创建账号。管理员账号可以通过 `flask --app app create-admin admin` 交互创建。

## 安全说明

本仓库的漏洞代码是有意设计的教学示例。SSRF 只读本地模拟映射，文件上传不保存文件，XSS sink 在无同源权限的 sandbox iframe 中运行。请只在本地学习，不要将其改造成针对未授权系统的测试工具。

详见根目录 [README.md](../README.md) 与 [实验手册](LABS.md)。
