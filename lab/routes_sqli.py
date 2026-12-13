from __future__ import annotations

import sqlite3

from flask import Blueprint, render_template, request

from lab.controls import Controls
from lab.db import LabState

routes_sqli = Blueprint("routes_sqli", __name__)


def _render_item(state: LabState, controls: Controls) -> tuple[str, int]:
    raw_id = request.args.get("id", "")
    if controls.sqli_parameterized:
        try:
            numeric_id = int(raw_id)
        except ValueError:
            return render_template("sqli_item.html", rows=[], error="Invalid id"), 400
        rows = state.execute("SELECT id,name,description FROM items WHERE id = ?", (numeric_id,))
        return render_template("sqli_item.html", rows=rows), 200
    try:
        sql = f"SELECT id,name,description FROM items WHERE id = {raw_id}"
        rows = state.execute(sql)
        return render_template("sqli_item.html", rows=rows), 200
    except sqlite3.Error as exc:
        return render_template("sqli_item.html", rows=[], error=str(exc)), 200


@routes_sqli.get("/item")
def item() -> tuple[str, int]:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_item(state, controls)


def _render_products(state: LabState, controls: Controls) -> str:
    category = request.args.get("category", "")
    try:
        if controls.sqli_parameterized:
            rows = state.execute("SELECT id,name,category FROM products WHERE category = ?", (category,))
        else:
            rows = state.execute(f"SELECT id,name,category FROM products WHERE category = '{category}'")
        return render_template("sqli_products.html", rows=rows)
    except sqlite3.Error:
        return render_template("sqli_products.html", rows=[], error="No products found")


@routes_sqli.get("/products")
def products() -> str:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_products(state, controls)


def _render_search(state: LabState, controls: Controls) -> str:
    query = request.args.get("q", "")
    try:
        if controls.sqli_parameterized:
            rows = state.execute("SELECT id,name,description FROM items WHERE name LIKE ?", (f"%{query}%",))
        else:
            rows = state.execute(f"SELECT id,name,description FROM items WHERE name LIKE '%{query}%'")
        return render_template("sqli_search.html", rows=rows)
    except sqlite3.Error as exc:
        return render_template("sqli_search.html", rows=[], error=str(exc))


@routes_sqli.get("/search")
def search() -> str:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_search(state, controls)


def _render_lookup(state: LabState, controls: Controls) -> str:
    username = request.values.get("username", "")
    try:
        if controls.sqli_parameterized:
            rows = state.execute("SELECT id,username FROM users WHERE username = ?", (username,))
        else:
            rows = state.execute(f"SELECT id,username FROM users WHERE username = '{username}'")
        return render_template("sqli_lookup.html", rows=rows, count=len(rows), username=username)
    except sqlite3.Error:
        return render_template("sqli_lookup.html", rows=[], count=0, username=username)


@routes_sqli.route("/users/lookup", methods=["GET", "POST"])
def users_lookup() -> str:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_lookup(state, controls)


def _render_articles(state: LabState, controls: Controls) -> str:
    author = request.args.get("author", "")
    try:
        if controls.sqli_parameterized:
            rows = state.execute("SELECT id,title,author FROM articles WHERE author = ?", (author,))
        else:
            rows = state.execute(f'SELECT id,title,author FROM articles WHERE author = "{author}"')
        return render_template("sqli_articles.html", rows=rows)
    except sqlite3.Error:
        return render_template("sqli_articles.html", rows=[])


@routes_sqli.get("/articles")
def articles() -> str:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_articles(state, controls)


def _render_profile_view(state: LabState, controls: Controls) -> tuple[str, int]:
    raw_uid = request.args.get("uid", "")
    if controls.sqli_parameterized:
        try:
            uid = int(raw_uid)
        except ValueError:
            return render_template("sqli_profile_view.html", rows=[], error="Invalid uid"), 400
        rows = state.execute("SELECT id,username FROM users WHERE id = ?", (uid,))
        return render_template("sqli_profile_view.html", rows=rows), 200
    try:
        rows = state.execute(f"SELECT id,username FROM users WHERE (id = {raw_uid})")
        return render_template("sqli_profile_view.html", rows=rows), 200
    except sqlite3.Error as exc:
        return render_template("sqli_profile_view.html", rows=[], error=str(exc)), 200


@routes_sqli.get("/profile/view")
def profile_view() -> tuple[str, int]:
    state: LabState = routes_sqli.state  # type: ignore[attr-defined]
    controls: Controls = routes_sqli.controls  # type: ignore[attr-defined]
    return _render_profile_view(state, controls)
