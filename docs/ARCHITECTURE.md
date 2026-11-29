# WebSecLab 项目架构

## 请求结构

```text
浏览器（中文 HTML/CSS/JavaScript）
            │ HTTP（默认 127.0.0.1）
            ▼
Flask 应用工厂：会话认证、CSRF、安全响应头、角色检查
     ├── auth.py：注册、登录、退出、管理员页
     ├── main.py：首页、进度、报告导出
     └── labs/：按模块拆分的五类本地实验与隔离 XSS 预览
            │ 参数化 SQLite 查询（SQL 注入课程除外）
            ▼
SQLite：users / products / completions
```

## 主要模块

- `webseclab/__init__.py`：应用工厂、配置、会话用户加载、所有 POST 的 CSRF 校验、HTTP 安全头和错误页。
- `webseclab/auth.py`：用户名校验、密码哈希与校验、登录保护和管理员角色装饰器。
- `webseclab/db.py`、`schema.sql`：每请求 SQLite 连接、表初始化、初始化和管理员 CLI 命令。
- `webseclab/main.py`：首页、当前用户进度、报告页面以及 JSON/CSV 导出。
- `webseclab/labs/`：模块化实验包（含 `catalog.py`、`source_viewer.py`、`sqli.py`、`xss.py`、`idor.py`、`upload.py`、`ssrf.py`）。只有 SQL 注入实验的漏洞分支会拼接只读 SELECT；其他风险通过局部数据模拟。
- `templates/`、`static/`：服务端渲染的中文模板（含共享实验头部 `_lab_header.html`）、响应式样式和少量交互脚本。
- `tests/test_app.py`：注册、身份与角色权限、CSRF、五类实验、报告和安全头测试。

## 数据与权限

`users` 保存用户名、Werkzeug 哈希和 `learner`/`admin` 角色；`products` 是固定虚构商品；`completions` 以用户 ID 和实验 slug 为联合主键，报告只按当前登录用户查询。

每个 POST 都要求会话 CSRF token。注册用户无法提交角色字段；管理员只能经 `flask --app app create-admin <用户名>` 交互创建。报告下载需要登录，越权实验中的固定对象只是课堂模拟，不会关联真实用户数据。

## 安全边界

- 默认开发服务器绑定回环地址，不对局域网开放。
- SSRF 分支对固定 URL 字符串查本地映射表，不包含 `requests`、`urllib` 网络调用、DNS 或 socket。
- 上传演示在安全模式检查文件名、扩展名和少量图片文件头，不持久化文件，也不将文件作为可执行内容服务。
- XSS 父页面以两次独立 POST 向漏洞版和安全版 iframe 提交同一 payload；两个 iframe 均仅设 `sandbox="allow-scripts"`，没有 `allow-same-origin`、表单、弹窗或顶层导航权限。预览各自生成 Nonce 并使用专用 CSP：共同允许带 Nonce 的固定模板脚本/样式，漏洞版仅以 `script-src-attr 'unsafe-inline'` 开放本地事件属性演示，安全版用 `script-src-attr 'none'` 禁止事件处理器。主教学页仍使用全局 `script-src 'self'` 策略。
- SQL 注入演示只查询内置商品，使用 `execute` 单语句接口且不开放写入语句。
- 此项目是教学靶场，不是生产级部署方案。不要把演示服务暴露到公网。

## 扩展方式

新增或升级实验时，在 `webseclab/labs/catalog.py` 维护教学元数据，在 `webseclab/labs/` 下新增或更新对应模块路由并沿用统一五段式模板（或暂时沿用 `lab.html`）。完成条件要明确且写入 `completions`。为新流程添加隔离边界说明和自动化测试。
