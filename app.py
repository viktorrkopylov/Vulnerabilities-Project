import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
from flask import (
    Flask, abort, current_app, flash, g, redirect, render_template, request,
    session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


STATUSES = {"new": "Новая", "in_progress": "В работе", "closed": "Закрыта"}
NEXT_STATUS = {"new": "in_progress", "in_progress": "closed"}
STATUS_ACTION = {"in_progress": "Взять в работу", "closed": "Закрыть заявку"}
MOSCOW = timezone(timedelta(hours=3), "MSK")
TICKET_PATH = "/tickets/<int(min=1,max=9223372036854775807):ticket_id>"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        DATABASE=Path(app.instance_path) / "support.sqlite3",
        SECRET_KEY=os.environ.get("SUPPORT_SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SUPPORT_COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config is not None:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.jinja_env.globals.update(statuses=STATUSES, status_action=STATUS_ACTION)

    @app.template_filter("local_time")
    def local_time(timestamp):
        utc_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        return utc_time.astimezone(MOSCOW).strftime("%d.%m.%Y, %H:%M")

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.cli.command("init-db")
    def init_db_command():
        with app.open_resource("schema.sql", mode="r") as schema:
            get_db().executescript(schema.read())
        click.echo("База данных готова.")

    @app.cli.command("create-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(["user", "operator"]), default="user", show_default=True)
    @click.password_option()
    def create_user_command(username, role, password):
        username = username.lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,39}", username):
            raise click.ClickException(
                "Логин должен содержать от 3 до 40 латинских букв, цифр, точек, "
                "дефисов или подчёркиваний и начинаться с буквы или цифры."
            )
        if not 12 <= len(password) <= 256:
            raise click.ClickException("Пароль должен содержать от 12 до 256 символов.")
        db = get_db()
        try:
            with db:
                db.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), role),
                )
        except sqlite3.IntegrityError as error:
            raise click.ClickException("Такой логин уже существует.") from error
        click.echo(f"Создана учётная запись {username}.")

    @app.before_request
    def prepare_request():
        g.user = None
        if request.endpoint == "static":
            return
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        if request.method == "POST":
            supplied = request.form.get("csrf_token", "").encode()
            if not secrets.compare_digest(session["csrf"].encode(), supplied):
                abort(400)
        user_id = session.get("user_id")
        if user_id is not None:
            g.user = get_db().execute(
                "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        if request.endpoint not in {None, "login"} and g.user is None:
            return redirect(url_for("login"), code=303)

    @app.after_request
    def set_response_headers(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if g.user is not None:
            return redirect(url_for("index"), code=303)
        username = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            account = get_db().execute(
                "SELECT id, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            if (
                account is not None
                and len(password) <= 256
                and check_password_hash(account["password_hash"], password)
            ):
                session.clear()
                session["user_id"] = account["id"]
                return redirect(url_for("index"), code=303)
            flash("Неверный логин или пароль.", "error")
            return render_template("login.html", username=username), 401
        return render_template("login.html", username=username)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.get("/")
    def index():
        selected = request.args.get("status", "")
        if selected and selected not in STATUSES:
            abort(400)
        tickets = get_db().execute(
            """SELECT tickets.*, users.username
               FROM tickets JOIN users ON users.id = tickets.author_id
               WHERE ? = 'operator' OR tickets.author_id = ?
               ORDER BY tickets.id DESC""",
            (g.user["role"], g.user["id"]),
        ).fetchall()
        counts = dict.fromkeys(STATUSES, 0)
        for ticket in tickets:
            counts[ticket["status"]] += 1
        visible = [ticket for ticket in tickets if not selected or ticket["status"] == selected]
        return render_template(
            "index.html", tickets=visible, counts=counts, total=len(tickets), selected=selected
        )

    @app.route("/tickets/new", methods=("GET", "POST"))
    def new_ticket():
        if g.user["role"] != "user":
            abort(403)
        title = description = ""
        errors = {}
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            if not 1 <= len(title) <= 120 or "\x00" in title:
                errors["title"] = "Укажите тему длиной от 1 до 120 символов."
            if not 1 <= len(description) <= 4000 or "\x00" in description:
                errors["description"] = "Укажите описание длиной от 1 до 4000 символов."
            if not errors:
                db = get_db()
                with db:
                    ticket_id = db.execute(
                        "INSERT INTO tickets (author_id, title, description) VALUES (?, ?, ?)",
                        (g.user["id"], title, description),
                    ).lastrowid
                flash("Заявка создана.", "success")
                return redirect(url_for("ticket_detail", ticket_id=ticket_id), code=303)
        return render_template(
            "new_ticket.html", title=title, description=description, errors=errors,
        ), 422 if errors else 200

    @app.get(TICKET_PATH)
    def ticket_detail(ticket_id):
        ticket = get_db().execute(
            """SELECT tickets.*, users.username
               FROM tickets JOIN users ON users.id = tickets.author_id
               WHERE tickets.id = ? AND (? = 'operator' OR tickets.author_id = ?)""",
            (ticket_id, g.user["role"], g.user["id"]),
        ).fetchone()
        if ticket is None:
            abort(404)
        return render_template("ticket.html", ticket=ticket, next_status=NEXT_STATUS.get(ticket["status"]))

    @app.post(TICKET_PATH + "/status")
    def update_status(ticket_id):
        if g.user["role"] != "operator":
            abort(403)
        db = get_db()
        new_status = request.form.get("status", "")
        with db:
            ticket = db.execute("SELECT status FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
            if ticket is None:
                abort(404)
            current_status = ticket["status"]
            if NEXT_STATUS.get(current_status) != new_status:
                abort(409)
            updated = db.execute(
                """UPDATE tickets SET status = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                   WHERE id = ? AND status = ?""",
                (new_status, ticket_id, current_status),
            )
            if updated.rowcount != 1:
                abort(409)
        flash("Статус обновлён.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id), code=303)

    def show_error(error):
        messages = {
            400: ("Некорректный запрос", "Вернитесь к форме и попробуйте снова."),
            403: ("Доступ ограничен", "Для этого действия недостаточно прав."),
            404: ("Страница не найдена", "Проверьте адрес или вернитесь к списку заявок."),
            409: ("Статус изменился", "Откройте заявку снова, чтобы увидеть актуальный статус."),
            413: ("Запрос слишком большой", "Сократите текст и отправьте форму снова."),
        }
        heading, message = messages[error.code]
        return render_template("error.html", heading=heading, message=message), error.code

    for code in (400, 403, 404, 409, 413):
        app.register_error_handler(code, show_error)

    return app
