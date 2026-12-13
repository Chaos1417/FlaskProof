from __future__ import annotations

import collections.abc
import dataclasses
import json
import types
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar, Union, get_args, get_origin, get_type_hints

T = TypeVar("T")


def secret_field(default: Any = "") -> Any:
    return dataclasses.field(default=default, repr=False, compare=False, metadata={"secret": True})


def to_jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        out: dict[str, Any] = {}
        for item in dataclasses.fields(value):
            if item.metadata.get("secret"):
                continue
            out[item.metadata.get("json", item.name)] = to_jsonable(getattr(value, item.name))
        return out
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        raise TypeError("bytes values must not be serialized")
    if isinstance(value, (tuple, list)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((to_jsonable(v) for v in value), key=str)
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    return value


def _check_scalar(tp: type, data: Any) -> Any:
    if tp is bool:
        if not isinstance(data, bool):
            raise TypeError(f"expected bool, got {type(data).__name__}")
        return data
    if tp is int:
        if isinstance(data, bool) or not isinstance(data, int):
            raise TypeError(f"expected int, got {type(data).__name__}")
        return data
    if tp is float:
        if isinstance(data, bool) or not isinstance(data, (int, float)):
            raise TypeError(f"expected float, got {type(data).__name__}")
        return float(data)
    if tp is str:
        if not isinstance(data, str):
            raise TypeError(f"expected str, got {type(data).__name__}")
        return data
    raise TypeError(f"unsupported scalar type {tp!r}")


def from_jsonable(tp: Any, data: Any) -> Any:
    origin = get_origin(tp)
    if tp is Any:
        return data
    if origin in (Union, types.UnionType):
        members = get_args(tp)
        if data is None and type(None) in members:
            return None
        errors: list[Exception] = []
        for member in members:
            if member is type(None):
                continue
            try:
                return from_jsonable(member, data)
            except (TypeError, ValueError, KeyError) as exc:
                errors.append(exc)
        raise ValueError(f"no union member of {tp!r} accepts {data!r}: {errors}")
    if origin is tuple:
        args = get_args(tp)
        if not isinstance(data, (list, tuple)):
            raise TypeError("expected sequence for tuple")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(from_jsonable(args[0], item) for item in data)
        return tuple(from_jsonable(a, item) for a, item in zip(args, data, strict=True))
    if origin is list:
        return [from_jsonable(get_args(tp)[0], item) for item in data]
    if origin in (dict, collections.abc.Mapping):
        value_type = get_args(tp)[1]
        return {str(k): from_jsonable(value_type, v) for k, v in data.items()}
    if isinstance(tp, type) and issubclass(tp, Enum):
        return tp(data)
    if tp is Path:
        return Path(data)
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return _build_dataclass(tp, data)
    return _check_scalar(tp, data)


def _build_dataclass(cls: type[T], data: Any) -> T:
    if not isinstance(data, dict):
        raise TypeError(f"expected object for {cls.__name__}")
    hints = get_type_hints(cls)
    known: dict[str, dataclasses.Field[Any]] = {}
    for item in dataclasses.fields(cls):  # type: ignore[arg-type]
        known[item.metadata.get("json", item.name)] = item
    unknown = set(data) - set(known)
    if unknown:
        raise ValueError(f"unknown fields for {cls.__name__}: {sorted(unknown)}")
    kwargs: dict[str, Any] = {}
    for key, item in known.items():
        if key in data:
            kwargs[item.name] = from_jsonable(hints[item.name], data[key])
            continue
        has_default = (
            item.default is not dataclasses.MISSING
            or item.default_factory is not dataclasses.MISSING
        )
        if not has_default:
            raise KeyError(f"missing required field {cls.__name__}.{key}")
    return cls(**kwargs)


def dumps_pretty(value: Any) -> str:
    return json.dumps(to_jsonable(value), sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def dumps_canonical(value: Any) -> str:
    return json.dumps(
        to_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def loads_into(cls: type[T], text: str) -> T:
    return from_jsonable(cls, json.loads(text))
