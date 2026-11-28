"""SQLite 连接和数据库初始化。"""
import sqlite3
from pathlib import Path
import re

import click
from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    db.executescript(schema)
    db.commit()


def init_app(app):
    app.cli.add_command(init_db_command)
    app.cli.add_command(create_admin_command)


@click.command("init-db")
def init_db_command():
    """创建表并填充安全实验用的虚构商品数据。"""
    init_db()
    click.echo("数据库初始化完成。")


@click.command("create-admin")
@click.argument("username")
def create_admin_command(username):
    """交互式创建管理员账号，不设置默认口令。"""
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
        raise click.ClickException("用户名需为 3–24 位字母、数字或下划线。")
    password = click.prompt("管理员密码（至少 10 位）", hide_input=True, confirmation_prompt=True)
    if len(password) < 10 or len(password) > 128:
        raise click.ClickException("密码长度需为 10–128 位。")
    db = get_db()
    try:
        db.execute("INSERT INTO users(username, password_hash, role) VALUES (?, ?, 'admin')",
                   (username, generate_password_hash(password)))
        db.commit()
    except sqlite3.IntegrityError as exc:
        raise click.ClickException("该用户名已存在。") from exc
    click.echo(f"管理员 {username} 已创建。")

