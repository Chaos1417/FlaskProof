from __future__ import annotations

import re

_SEPARATOR_PATTERN = re.compile(r";|&&|\|\||\||\n")
_ECHO_PATTERN = re.compile(r"^echo(?:\s+(.*))?$", re.DOTALL)
_ALLOWED_ECHO_PATTERN = re.compile(r"[\w .,:-]{0,80}", re.ASCII)


def strip_matching_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def split_echo_command(command: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in _SEPARATOR_PATTERN.split(command) if part.strip())


def _echo_part(part: str) -> str | None:
    match = _ECHO_PATTERN.match(part.strip())
    if match is None:
        return None
    rest = match.group(1)
    if rest is None:
        return ""
    return strip_matching_quotes(rest)


def simulated_shell(command: str) -> str:
    output: list[str] = []
    for part in split_echo_command(command):
        result = _echo_part(part)
        if result is None:
            output.append("sh: command not found")
        else:
            output.append(result)
    return "\n".join(output)


def is_safe_echo_message(message: str) -> bool:
    if len(message) > 80:
        return False
    return _ALLOWED_ECHO_PATTERN.fullmatch(message) is not None


def safe_echo(message: str) -> str:
    if not is_safe_echo_message(message):
        return ""
    return message


def echo_output(message: str) -> str:
    if not is_safe_echo_message(message):
        return ""
    return simulated_shell("echo " + message)


def split_for_output(command: str) -> list[str]:
    return list(split_echo_command(command))


def contains_shell_separator(command: str) -> bool:
    return _SEPARATOR_PATTERN.search(command) is not None


def normalize_echo_argument(argument: str) -> str:
    return strip_matching_quotes(argument)


def render_echo_line(message: str) -> str:
    return "echo " + message


def is_echo_command(command: str) -> bool:
    return _echo_part(command.strip()) is not None


def echo_only(command: str) -> str:
    if not is_echo_command(command):
        return "sh: command not found"
    result = _echo_part(command)
    return result if result is not None else "sh: command not found"
