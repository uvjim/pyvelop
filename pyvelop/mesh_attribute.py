"""Representation on an attribute for any MeshEntity and the Mesh itself."""

# region #-- imports --#
from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator, Sized
from dataclasses import dataclass, field
from enum import StrEnum, auto
from typing import Any

from .action_registry import ActionKey
from .serialization import JSONValue, MeshSerialiser

# endregion

_LOGGER = logging.getLogger(__name__)


class AttributeAction(StrEnum):
    """Possible actions for the action of an attribute in the audit histroy."""

    INIT = auto()
    REPLACE = auto()
    MERGE = auto()


@dataclass(frozen=True, slots=True)
class AttributeAuditEntry[PropType](MeshSerialiser):
    """Representation of an audit log entry.

    :param index: item number to set if the audit entry relates to an item in a list.
    :param source: the source of the entry.
    :param value: the value of the entry created by the source.
    :param kind: the type of action relating to the audit entry.
    """

    index: int | None = field(default=None, kw_only=True)
    source: ActionKey
    value: PropType
    kind: AttributeAction = field(default=AttributeAction.INIT, kw_only=True)

    _EXPORT_PROPERTIES = ("index", "source", "value", "type")

    @property
    def type(self) -> str:
        """Return the serialized audit action name."""

        return self.kind.value


@dataclass(frozen=True, slots=True)
class MeshAttribute[PropType](MeshSerialiser):
    """Base representation of an attribute."""

    value: PropType
    audit: tuple[AttributeAuditEntry, ...]

    def __bool__(self) -> bool:
        """Truthy method based on wrapped value."""

        return bool(self.value)

    def __eq__(self, other) -> bool:
        """Equal comparison method based on wrapped value."""
        if isinstance(other, MeshAttribute):
            return self.value == other.value
        return self.value == other

    def __getattr__(self, name: str):
        """Missing attribute lookup."""

        return getattr(self.value, name)

    def __iter__(self) -> Iterator[Any]:
        """Iterate over wrapped value."""

        if isinstance(self.value, Iterable):
            return iter(self.value)
        raise TypeError(f"{type(self.value).__name__} does not support iteration")

    def __len__(self) -> int:
        """Length method based on wrapped value."""

        if isinstance(self.value, Sized):
            return len(self.value)
        raise TypeError(f"{type(self.value).__name__} does not support len()")

    def __str__(self) -> str:
        """Return the string representation based on the wrapped value."""

        return str(self.value)

    def __repr__(self) -> str:
        """Return the repr string."""

        return f"{self.__class__.__name__}(value={self.value!r})"

    def to_dict(self, *, include_audit: bool = False) -> JSONValue:
        """Convert the instance to a dictionary.

        :param include_audit: `True` to include the audit history in the return.
        :return: a JSON safe dictionary representing the object.
        """

        if include_audit:
            ret: dict[str, JSONValue] = {
                "value": self._serialise(self.value, include_audit=include_audit),
                "audit": [self._serialise(entry, include_audit=include_audit) for entry in self.audit],
            }
            return ret

        return self._serialise(self.value, include_audit=include_audit)
