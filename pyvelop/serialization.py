"""Shared serialization utilities for pyvelop objects."""

from __future__ import annotations

import datetime as dt
import enum
import inspect
from collections.abc import Iterable, Mapping
from typing import Any, cast

JSONPrimitive = str | int | float | bool | None
JSONValue = JSONPrimitive | list["JSONValue"] | dict[str, "JSONValue"]


def to_jsonable(obj: Any, *, include_audit: bool = False) -> JSONValue:
    """Convert an arbitrary object to a structure json.dumps can handle."""

    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj

    if isinstance(obj, dt.datetime):
        return obj.isoformat()

    if isinstance(obj, enum.Enum):
        value = obj.value
        return value if isinstance(value, (str, int, float, bool, type(None))) else repr(obj)

    if hasattr(obj, "to_dict") and callable(getattr(obj, "to_dict", None)):
        method = cast(Any, obj).to_dict
        if "include_audit" in inspect.signature(method).parameters:
            return method(include_audit=include_audit)
        return method()

    if isinstance(obj, Mapping):
        return {str(key): to_jsonable(value, include_audit=include_audit) for key, value in obj.items()}

    if isinstance(obj, (list, tuple)):
        return [to_jsonable(value, include_audit=include_audit) for value in obj]

    if isinstance(obj, Iterable) and not isinstance(obj, (str, bytes, bytearray)):
        try:
            return [to_jsonable(value, include_audit=include_audit) for value in obj]
        except TypeError:
            return repr(obj)

    return repr(obj)


class MeshSerialiser:
    """Serialize mesh objects using their declared export properties."""

    _EXPORT_PROPERTIES: tuple[str, ...] = ()

    def _serialise(self, value: Any, *, include_audit: bool = False) -> JSONValue:
        """Recursively convert a value to a JSON-compatible representation."""

        return to_jsonable(value, include_audit=include_audit)

    def to_dict(self, *, include_audit: bool = False) -> dict[str, Any]:
        """Serialize this instance into a dictionary."""

        result: dict[str, Any] = {}
        for prop in self._EXPORT_PROPERTIES:
            try:
                value = getattr(self, prop)
                result[prop] = self._serialise(value, include_audit=include_audit)
            except AttributeError:
                continue
        return result
