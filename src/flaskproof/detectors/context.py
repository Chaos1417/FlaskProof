from __future__ import annotations


def locate_contexts(html: str, canary: str) -> tuple[str, ...]:
    if not html or not canary:
        return ()
    lower_html = html.lower()
    lower_canary = canary.lower()
    contexts: list[str] = []
    index = 0
    while True:
        found = lower_html.find(lower_canary, index)
        if found < 0:
            break
        before = html[:found]
        lower_before = lower_html[:found]
        comment_start = lower_before.rfind("<!--")
        comment_end = lower_html.find("-->", found)
        if comment_start >= 0 and (comment_end < 0 or found < comment_end):
            context = "comment"
        else:
            script_start = lower_before.rfind("<script")
            script_end = lower_before.rfind("</script")
            style_start = lower_before.rfind("<style")
            style_end = lower_before.rfind("</style")
            if script_start > script_end:
                context = "script"
            elif style_start > style_end:
                context = "style"
            else:
                open_start = lower_before.rfind("<")
                close_start = lower_before.rfind(">")
                if open_start >= close_start:
                    tag_text = html[open_start + 1 : found].strip().lower()
                    tag_name = tag_text.split(None, 1)[0].split("/", 1)[0]
                    if tag_name == "script":
                        context = "script"
                    elif tag_name == "style":
                        context = "style"
                    else:
                        equals = before.rfind("=")
                        if equals > open_start:
                            after_equals = html[equals + 1 : found].lstrip()
                            if after_equals.startswith('"'):
                                context = "quoted_attr_dq"
                            elif after_equals.startswith("'"):
                                context = "quoted_attr_sq"
                            else:
                                context = "unquoted_attr"
                        else:
                            context = "html_text"
                else:
                    context = "html_text"
        if context not in contexts:
            contexts.append(context)
        index = found + len(canary)
    return tuple(contexts)
