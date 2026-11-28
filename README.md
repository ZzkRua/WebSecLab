# WebSecLab

WebSecLab 是一个使用 Python、Flask、SQLite、HTML、CSS 和 JavaScript 构建的中文 Web 安全学习平台。它提供注册登录、学习进度、五个可交互的本地漏洞实验，以及 JSON/CSV 学习报告。

> **实验边界：**所有实验仅在当前本地应用内运行。商品与记录都是虚构数据；SSRF 是固定字典模拟，不发出 DNS、HTTP 或 socket 请求；上传实验只检查文件名和少量图片签名字节，应用不持久化或执行文件（请求解析期由框架按大小上限处理临时流）；XSS 演示被限制在 `sandbox="allow-scripts"` 且不包含 `allow-same-origin` 的 iframe 内。

## 功能

- 注册、登录、退出；密码使用 Werkzeug 安全哈希存储。
- 会话认证、全站 POST CSRF 校验、开放重定向校验、学习者/管理员角色检查；管理员通过命令行创建。
- SQL 注入、XSS、越权访问、文件上传和 SSRF 五个实验主题。
- 每个实验包含漏洞原理、检测方法、修复方案、修复前后对比和可操作演示。
- 每用户独立保存完成记录，可查看进度并导出 JSON 或 CSV 报告。
- SQLite 数据库、响应安全头、大小限制与响应式中文界面。

## 模块演进进度

项目按模块持续迭代升级（统一向“原理 + 渐进实验 + 真实源码对照 + 独立挑战/验收”演进）：

| 模块 | 当前阶段 | 核心亮点 / 待办 |
|---|---|---|
| **SQL 注入** | 已深度升级 | 真实 SQLite 查询、`sys.settrace` 执行行追踪、真实源码对比、独立实战挑战与考核题 |
| **跨站脚本（XSS）** | 已深度升级 | 双 sandbox iframe（无 `allow-same-origin`）、独立 Nonce/CSP 策略对照、CSP 事件探针、真实源码展示与知识小测 |
| **越权访问（IDOR）** | 初版（迭代中） | 计划升级为真实 SQLite 多账号资源与水平/垂直权限矩阵 |
| **文件上传** | 初版（迭代中） | 计划升级为多层校验对照（后缀/MIME/文件头签名）与安全边界测试 |
| **SSRF** | 初版（迭代中） | 计划升级为基于 `urlparse`/`ipaddress` 的策略校验与零出网拦截测试 |

## 快速开始

要求 Python 3.10 或更高版本。

### Windows 一键启动（推荐）

确保已安装 Python 3.10 或更高版本，然后在文件资源管理器中双击项目根目录的 `start.bat`。脚本会检查所需项目文件和 Python，创建并激活 `.venv`，安装 `requirements.txt` 中缺少的依赖，并在数据库未初始化时运行 `init_db.py`，最后启动 Flask。

首次安装缺失依赖时需要网络连接。启动成功后访问 <http://127.0.0.1:5000>。按 `Ctrl+C` 或关闭启动窗口即可停止 Flask 服务；服务运行在当前窗口前台，因此不需要单独的 `stop.bat`。

### Windows（PowerShell）

假设终端当前位于项目目录的上一级目录，且项目目录名为 `WebSecLab`：

```powershell
cd .\WebSecLab
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python init_db.py
python run.py
```

如果 PowerShell 阻止激活脚本，也可以直接运行：

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe init_db.py
.venv\Scripts\python.exe run.py
```

### Linux / macOS

```bash
cd /path/to/WebSecLab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python init_db.py
python run.py
```

打开 <http://127.0.0.1:5000>，创建学习账号开始使用。开发服务器默认只绑定 `127.0.0.1`。停止运行按 `Ctrl+C`。

首次运行也可以使用 Flask CLI 初始化：

```bash
flask --app app init-db
```

### 创建管理员

初始化数据库后运行下面命令，并按提示输入管理员密码（10–128 位）：

```bash
flask --app app create-admin admin
```

普通注册用户始终是 `learner`，不能自行指定角色。管理员账号仅用于本机管理页。

## 配置

- `WEBSECLAB_SECRET`：设置随机会话密钥；未设置时应用会在每次启动时自动生成临时随机密钥（重启后现有会话失效），建议持久化运行时显式配置强随机值。
- `PORT`：更改本地开发端口，默认 `5000`。
- `WEBSECLAB_HTTPS=1`：HTTPS 部署时启用 Secure Cookie。默认本地 HTTP 不开启。
- 默认数据库：`instance/webseclab.sqlite3`。该目录不纳入 Git。
- 单次请求限制为 2 MB。实验站不用于公网生产部署。

生成随机密钥示例：

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## 测试

```bash
python -m unittest discover -s tests -v
```

测试使用临时 SQLite 数据库，不改动默认学习数据。

## 项目文档

- [项目架构说明](docs/ARCHITECTURE.md)
- [实验原理与操作手册](docs/LABS.md)
- [GitHub 项目介绍](docs/GITHUB.md)

## 目录结构

```text
app.py                    Flask CLI 入口
run.py                    本地启动入口
start.bat                 Windows 一键启动入口
init_db.py                数据库初始化脚本
requirements.txt
webseclab/
  __init__.py             应用工厂、认证加载、CSRF 与安全响应头
  auth.py                 注册、登录、退出、角色控制
  db.py / schema.sql      SQLite 连接、命令和表结构
  main.py                 首页、进度、报告下载
  labs.py                 五个受限本地实验
  templates/              Jinja 中文页面
  static/                 本地 CSS 与 JavaScript
tests/                    自动化测试
docs/                     架构、实验与 GitHub 介绍
```

## 许可与范围

本项目采用 [MIT License](LICENSE) 开源，仅用于本机学习、教学演练和代码审阅。漏洞模式是有意设计的教学代码，不应直接复制到业务系统。实验功能没有真实目标扫描、外部请求、命令执行或应用级文件持久化能力。
