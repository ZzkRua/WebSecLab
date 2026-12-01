# WebSecLab

> 一个本地运行的中文 Web 安全教学靶场，包含五个实验板块，在同一套界面里直接对比漏洞版与安全版的真实行为、源码流向和修复边界。

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-267453)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57)
[![CI](https://github.com/ZzkRua/WebSecLab/actions/workflows/ci.yml/badge.svg)](https://github.com/ZzkRua/WebSecLab/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

> [!NOTE]
> **本地实验边界：** 所有实验只在本机回环地址（`127.0.0.1`）运行，使用虚构数据。SQL 注入只对内置商品表执行单条只读 `SELECT`；XSS 预览隔离在 `sandbox="allow-scripts"`（无 `allow-same-origin`）的不透明源 iframe 内；SSRF 基于固定本地字典模拟，零真实 DNS 或网络出网；文件上传仅校验文件名与开头签名字节，不持久化、不执行（请求解析期由框架按大小上限处理临时流）。

---

## 这是什么

这是我一边学 Web 安全一边搭起来的本地练习靶场，用 **Python + Flask + SQLite** 写成，没有用现成的一键靶场镜像。每个板块我都尽量把“写错的漏洞版”和“改对的安全版”放在同一页里对照，方便把相同输入丢进去看两边到底差在哪一步。

之所以不只做“盲打 payload 出弹窗/拿 flag”，是因为光会背 payload 很容易在改源码或面试被追问时卡壳。所以在已升级的模块里，我按同一套思路拆成了三件事：

- **能跑通对照**：用统一输入框切换漏洞版/安全版，直接看请求和结果怎么变。
- **能看清链路**：把后端真实执行的源码、数据流向（如 SQLi 的 `sys.settrace` 追踪、XSS 的 Source → Track → Sink）摊开放在页面上。
- **能独立验收**：不靠提示自己构造攻击输入，再过五题小测、陌生代码审计大题和思考题，确认不是只会背现成答案。

---

## 界面预览

### SQL 注入：真实 SQL 构造与 `sys.settrace` 执行流追踪

![SQL 注入数据流与源码追踪](docs/images/sqli-trace.png)

### 跨站脚本（XSS）：结构化实验指引与双沙箱 CSP 对照

![XSS 漏洞实践与双沙箱预览](docs/images/xss-sandbox.png)

---

## 五个板块

| 板块 | 当前阶段 | 漏洞版演示 | 安全版防护与亮点 |
| --- | --- | --- | --- |
| **SQL 注入** | 已深度升级 | 字符串拼接构造 SQLite `SELECT` | 参数化查询（`?` 占位符）+ `sys.settrace` 行追踪 + 无提示实战挑战 / 小测 / 陌生代码审计 / 思考题 |
| **跨站脚本（XSS）** | 已深度升级 | `innerHTML` 解析输入 + 放宽 `script-src-attr` | `textContent` + `data-*` 传参 + 双不透明源沙箱 + 独立 Nonce/CSP 探针 + JS 上下文挑战 / 审计 |
| **越权访问（IDOR）** | 基础版（待扩展） | 修改对象 ID 读取他人模拟记录 | 服务端校验资源归属（计划升级为真实 SQLite 多账号权限矩阵） |
| **文件上传** | 基础版（待扩展） | 仅按宽松文件名规则放行 | 扩展名白名单 + 图片文件头签名校验，不落盘不执行（计划升级为多层校验对照） |
| **SSRF** | 基础版（待扩展） | 按用户输入查询本地内网/元数据模拟地址 | 固定白名单放行，纯本地字典零出网（计划升级为 `urlparse`/`ipaddress` 策略校验） |

除了实验本身，平台自身也按基础安全规范实现：Werkzeug 密码哈希存储、全站 POST CSRF 校验、登录 `next` 开放重定向防护、全局安全响应头、按登录用户隔离进度与 JSON/CSV 报告导出，以及覆盖核心路由与安全边界的自动化单元测试。

---

## 怎么跑起来

**环境要求**：Python 3.10 或更高版本。

- **Windows 一键启动（推荐）**：下载后直接双击根目录 `start.bat`（自动创建 `.venv`、安装缺失依赖并初始化数据库）。
- **Docker 一键启动**（仅映射至本机回环 `127.0.0.1:5000`）：

```bash
docker compose up --build
```

- **命令行启动（Windows PowerShell）**：

```powershell
# 1. 克隆仓库并进入目录
git clone https://github.com/ZzkRua/WebSecLab.git
cd WebSecLab

# 2. 创建虚拟环境并安装依赖（若系统使用 py 启动器，也可改用 py -3 -m venv .venv）
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. 初始化本地数据库
.venv\Scripts\python.exe init_db.py

# 4. 启动本地服务
.venv\Scripts\python.exe run.py
```

启动后打开 <http://127.0.0.1:5000>，注册一个学习账号登录即可进入各个实验；按 `Ctrl+C` 停止服务。

**运行自动化测试**（使用独立临时 SQLite 数据库，不会影响默认学习数据）：

```powershell
.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

<details>
<summary>展开查看：Linux / macOS 启动、Flask CLI 初始化、创建管理员与环境变量配置</summary>

### Linux / macOS 启动

```bash
git clone https://github.com/ZzkRua/WebSecLab.git
cd WebSecLab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python init_db.py
python run.py
```

首次初始化也可使用 Flask CLI：`flask --app app init-db`。开发服务器默认只绑定回环地址 `127.0.0.1`。

### 创建管理员账号

初始化数据库后运行以下命令，并按提示输入管理员密码（10–128 位）：

```bash
flask --app app create-admin admin
```

普通注册用户始终为 `learner` 角色，管理员账号仅用于本机管理页。

### 环境变量与配置

- `WEBSECLAB_SECRET`：会话签名密钥；未设置时每次启动自动生成临时随机密钥（重启后会话失效），持久化运行建议显式配置：

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

- `PORT`：修改本地监听端口，默认 `5000`。
- `WEBSECLAB_HTTPS=1`：HTTPS 部署时启用 Secure Cookie，默认本地 HTTP 不开启。
- 默认数据库路径：`instance/webseclab.sqlite3`（已忽略不入库）；单次请求体积上限为 2 MB。

</details>

---

## 目录结构

```text
WebSecLab/
├── app.py                        Flask CLI 入口
├── run.py                        本地启动入口
├── start.bat                     Windows 一键启动脚本
├── init_db.py                    数据库初始化脚本
├── requirements.txt              Python 依赖清单
├── Dockerfile / docker-compose.yml   容器化一键启动配置
├── .github/workflows/ci.yml      GitHub Actions 自动测试与镜像构建检查
├── webseclab/
│   ├── __init__.py               应用工厂、登录态、CSRF 与安全响应头
│   ├── auth.py                   注册、登录、退出与角色检查
│   ├── db.py / schema.sql        SQLite 连接、CLI 命令与表结构
│   ├── main.py                   首页、学习进度与 JSON/CSV 报告导出
│   ├── labs/                     五个实验模块（按模块拆分）
│   │   ├── __init__.py           实验蓝图注册与公共导出
│   │   ├── catalog.py            实验元数据与完成状态记录
│   │   ├── source_viewer.py      Python / JS / HTML-Jinja 源码分词高亮
│   │   ├── sqli.py               SQL 注入实验与 sys.settrace 追踪
│   │   ├── xss.py                XSS 双沙箱预览、CSP/Nonce 与静态验证
│   │   └── idor.py / upload.py / ssrf.py   越权 / 上传 / SSRF 实验分支
│   ├── templates/                Jinja2 中文模板（含公共头 _lab_header.html）
│   └── static/                   本地样式与前端交互脚本
├── tests/test_app.py             自动化单元测试
└── docs/                         架构、实验手册与预览截图
```

延伸文档：[项目架构说明](docs/ARCHITECTURE.md) · [实验原理与操作手册](docs/LABS.md)

---

## 迭代阶段

- **阶段一 · 基础框架与五类实验基线**：搭建 Flask 应用工厂、账号认证、全站 POST CSRF / 安全响应头、五个可交互本地实验，以及 SQL 注入与 XSS 深度教学页。
- **阶段二 · 模块化重构、五段式统一与工程收尾（v0.2 封板）**：将后端实验拆分为 `webseclab/labs/` 模块包；统一 SQLi 与 XSS 五段式教学结构（统一输入台 + 目的/操作/观察指引卡 + 折叠源码 + 四部分独立验收区），补充三类 XSS 对比与 JS 上下文静态挑战，并补齐 Docker 容器化运行配置与 GitHub Actions CI 自动验证。
- **后续方向**：按需继续扩展其余基础模块深度内容，并与外部安全检测工具联动。

---

## 说明与许可

本项目采用 [MIT License](LICENSE) 开源，仅用于本地学习、教学演练与代码审计练习；所有漏洞代码均为有意保留的教学样本，严禁直接用于生产环境，也不要用其中的技术对任何未授权系统进行测试。
