from __future__ import annotations

import dataclasses
import importlib
import inspect
import pkgutil
import types
from enum import Enum
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints

import flaskproof.contracts as contracts_pkg

NON_DATA_MODULES = {"protocols", "serde", "ids", "enums"}


def contract_dataclasses() -> list[type]:
    found: dict[str, type] = {}
    for module_info in pkgutil.iter_modules(contracts_pkg.__path__):
        if module_info.name in NON_DATA_MODULES:
            continue
        module = importlib.import_module(f"flaskproof.contracts.{module_info.name}")
        for _, member in inspect.getmembers(module, inspect.isclass):
            if dataclasses.is_dataclass(member) and member.__module__ == module.__name__:
                found[f"{module.__name__}.{member.__name__}"] = member
    return [found[k] for k in sorted(found)]


def make_sample(tp: Any) -> Any:
    origin = get_origin(tp)
    if origin in (Union, types.UnionType):
        members = [a for a in get_args(tp) if a is not type(None)]
        return make_sample(members[0])
    if origin is tuple:
        args = get_args(tp)
        if len(args) == 2 and args[1] is Ellipsis:
            return (make_sample(args[0]),)
        return tuple(make_sample(a) for a in args)
    if origin is list:
        return [make_sample(get_args(tp)[0])]
    if origin is dict or (origin is not None and origin.__name__ == "Mapping"):
        return {"k": make_sample(get_args(tp)[1])}
    if isinstance(tp, type) and issubclass(tp, Enum):
        return list(tp)[0]
    if tp is Path:
        return Path("x")
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        hints = get_type_hints(tp)
        kwargs = {
            f.name: make_sample(hints[f.name])
            for f in dataclasses.fields(tp)
            if not f.metadata.get("secret")
        }
        return tp(**kwargs)
    return {str: "x", int: 1, float: 0.5, bool: True, bytes: b"x"}[tp]
