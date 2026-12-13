from __future__ import annotations

from flaskproof.contracts.enums import HttpMethod, ParamLocation
from flaskproof.crawler.html_extract import extract_page


def test_extract_links_filters_and_deduplicates() -> None:
    html = """
    <html><body>
      <a href="/about#top">About</a>
      <a href="/about#bottom">About Again</a>
      <a href="items?id=1">Items</a>
      <a href="//127.0.0.1:5000/proto">Proto</a>
      <a href="http://127.0.0.1:5000/abs">Abs</a>
      <a href="javascript:alert(1)">JS</a>
      <a href="mailto:test@example.invalid">Mail</a>
      <a href="">Empty</a>
      <area href="/map">
    </body></html>
    """
    page = extract_page(html, "http://127.0.0.1:5000/dir/index.html")
    assert page.links == (
        "http://127.0.0.1:5000/about",
        "http://127.0.0.1:5000/dir/items?id=1",
        "http://127.0.0.1:5000/proto",
        "http://127.0.0.1:5000/abs",
        "http://127.0.0.1:5000/map",
    )


def test_extract_forms_csrf_and_upload() -> None:
    html = """
    <form method="post" action="/comment">
      <input type="hidden" name="csrf_token" value="tok123">
      <textarea name="body">hello</textarea>
      <select name="cat"><option value="a">A</option><option value="b" selected>B</option></select>
      <input type="submit" name="go" value="Send">
    </form>
    <form method="post" action="/upload" enctype="multipart/form-data">
      <input type="file" name="avatar">
    </form>
    <form method="put" action="/ignored"><input name="x"></form>
    <form><input name="q" value="abc"></form>
    """
    page = extract_page(html, "http://127.0.0.1:5000/page")
    assert len(page.forms) == 2
    post_form = page.forms[0]
    assert post_form.action_path == "/comment"
    assert post_form.method is HttpMethod.POST
    assert post_form.has_csrf_field is True
    assert post_form.mutating is True
    assert [p.name for p in post_form.parameters] == ["csrf_token", "body", "cat"]
    assert post_form.parameters[0].hidden is True
    assert post_form.parameters[1].location is ParamLocation.FORM
    assert post_form.parameters[2].default_value == "b"

    get_form = page.forms[1]
    assert get_form.action_path == "/page"
    assert get_form.method is HttpMethod.GET
    assert get_form.parameters[0].location is ParamLocation.QUERY
    assert page.upload_urls == ("http://127.0.0.1:5000/upload",)


def test_extract_malformed_deep_and_huge_html() -> None:
    deep = ("<div>" * 1500) + '<a href="/deep">link</a>' + ("</div>" * 1500)
    page = extract_page(deep, "http://127.0.0.1:5000/")
    assert isinstance(page.links, tuple)

    huge = ("<a href='/x'>x</a>" * 100) + ("A" * (1024 * 1024 + 500)) + "<a href='/tail'>t</a>"
    huge_page = extract_page(huge, "http://127.0.0.1:5000/")
    assert "http://127.0.0.1:5000/tail" not in huge_page.links
