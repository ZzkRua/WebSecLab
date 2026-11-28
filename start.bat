@echo off
setlocal
chcp 65001 >nul
title WebSecLab - Local Security Lab

echo.
echo ========================================
echo          WebSecLab Windows 启动器
echo ========================================
echo [日志] 正在定位项目目录...
cd /d "%~dp0"
if errorlevel 1 goto :project_dir_error
echo [成功] 项目目录：%CD%
echo.

echo [1/7] 检查启动所需文件...
call :check_file "app.py"
if errorlevel 1 goto :fatal
call :check_file "run.py"
if errorlevel 1 goto :fatal
call :check_file "init_db.py"
if errorlevel 1 goto :fatal
call :check_file "requirements.txt"
if errorlevel 1 goto :fatal
echo [成功] 所需文件检查完成。
echo.

echo [2/7] 检查 Python...
set "PYTHON_CMD=python"
where py >nul 2>&1
if errorlevel 1 goto :check_python_command
py -3 --version >nul 2>&1
if errorlevel 1 goto :check_python_command
set "PYTHON_CMD=py -3"
goto :python_selected

:check_python_command
where python >nul 2>&1
if errorlevel 1 goto :python_error

:python_selected
echo [日志] 使用 Python 启动命令：%PYTHON_CMD%
call %PYTHON_CMD% --version
if errorlevel 1 goto :python_error
call %PYTHON_CMD% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 goto :python_version_error
echo [成功] Python 可用。
echo.

echo [3/7] 检查 .venv 虚拟环境...
if exist ".venv\Scripts\python.exe" goto :venv_exists
echo [日志] 未检测到 Windows 虚拟环境，开始创建 .venv...
call %PYTHON_CMD% -m venv ".venv"
if errorlevel 1 goto :venv_error
if not exist ".venv\Scripts\python.exe" goto :venv_error
echo [成功] .venv 创建完成。
goto :venv_ready

:venv_exists
echo [日志] 检测到现有 Windows 虚拟环境。

:venv_ready
if not exist ".venv\Scripts\activate.bat" goto :venv_error
echo [4/7] 激活虚拟环境...
call ".venv\Scripts\activate.bat"
if errorlevel 1 goto :activate_error
python --version
if errorlevel 1 goto :activate_error
python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 goto :python_version_error
echo [成功] 当前使用虚拟环境：%VIRTUAL_ENV%
echo.

echo [5/7] 检查并安装 requirements.txt 依赖...
python -m pip install -r requirements.txt
if errorlevel 1 goto :dependency_error
echo [成功] 依赖检查完成。
echo.

echo [6/7] 检查 SQLite 数据库...
if not exist "instance" mkdir "instance"
if errorlevel 1 goto :database_error
python -c "import sqlite3,sys; c=sqlite3.connect('instance/webseclab.sqlite3'); names={row[0] for row in c.execute('SELECT name FROM sqlite_master WHERE type=?',('table',))}; sys.exit(0 if names.issuperset(('users','products','completions')) else 1)" >nul 2>&1
if errorlevel 1 goto :initialize_database
echo [成功] 数据库表结构检查通过。
goto :database_checked

:initialize_database
echo [日志] 数据库尚未初始化或结构不完整，开始初始化...
python init_db.py
if errorlevel 1 goto :database_error
python -c "import sqlite3,sys; c=sqlite3.connect('instance/webseclab.sqlite3'); names={row[0] for row in c.execute('SELECT name FROM sqlite_master WHERE type=?',('table',))}; sys.exit(0 if names.issuperset(('users','products','completions')) else 1)" >nul 2>&1
if errorlevel 1 goto :database_error
echo [成功] 数据库初始化完成。

:database_checked
echo.
echo [7/7] 正在启动 Flask 服务...
echo [成功] 服务启动后请访问：http://127.0.0.1:5000
echo [提示] 服务将在此窗口前台运行；按 Ctrl+C 或关闭窗口可停止服务。
echo.
python run.py
set "APP_EXIT_CODE=%ERRORLEVEL%"
if "%APP_EXIT_CODE%"=="0" goto :server_stopped
echo.
echo [错误] Flask 服务已退出，进程返回代码：%APP_EXIT_CODE%
echo 请检查上方 Flask 错误日志，例如端口 5000 是否已被占用。
goto :after_server

:server_stopped
echo.
echo [日志] Flask 服务已停止。

:after_server
echo.
echo 按任意键关闭启动窗口...
pause >nul
exit /b %APP_EXIT_CODE%

:check_file
if exist "%~1" exit /b 0
echo [错误] 缺少必要文件：%~1
exit /b 1

:project_dir_error
echo [错误] 无法进入项目目录：%~dp0
goto :fatal

:python_error
echo [错误] 未找到可运行的 Python。请安装 Python 3.10 或更高版本，并确保 Python 或 Python Launcher 已加入 PATH。
goto :fatal

:python_version_error
echo [错误] Python 版本低于 3.10。请安装 Python 3.10 或更高版本后重新运行。
goto :fatal

:venv_error
echo [错误] 创建或检查 .venv 失败。请确认 Python 包含 venv 模块，并检查项目目录权限。
goto :fatal

:activate_error
echo [错误] 激活 .venv 失败。请删除损坏的 .venv 目录后重新运行。
goto :fatal

:dependency_error
echo [错误] 依赖安装失败。请检查网络连接、pip 配置和 requirements.txt。
goto :fatal

:database_error
echo [错误] 数据库检查或初始化失败。请检查 instance 目录权限和数据库文件。
goto :fatal

:fatal
echo.
echo WebSecLab 启动失败。请查看上方错误信息，修复后重新运行 start.bat。
echo 按任意键关闭启动窗口...
pause >nul
exit /b 1
