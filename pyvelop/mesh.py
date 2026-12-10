"""Representation of the mesh."""

# region #-- imports --#
from __future__ import annotations

import asyncio
import contextlib
import copy
import datetime as dt
import functools
import inspect
import logging
import math
import re
import time
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum, auto
from types import MappingProxyType, TracebackType
from typing import Any, Final, Literal, NamedTuple, Self, cast, overload

import aiohttp
from aiohttp import ClientSession

from . import __version__
from . import jnap as api
from .action_registry import (
    ActionDefinition,
    ActionFeatures,
    ActionKey,
    Actions,
    ActionScope,
    ActionVersionMap,
    build_action_redactions,
)
from .exceptions import (
    MeshActionRateLimited,
    MeshActionUnknown,
    MeshActionVersionNotImplemented,
    MeshAlreadyInProgress,
    MeshDeviceNotFoundResponse,
    MeshException,
    MeshInvalidCredentialsNoRetry,
    MeshInvalidOutput,
    MeshNeedsAuthAndRefresh,
    MeshNodeNotPrimary,
)
from .jnap import (
    JnapPayloadSingle,
    JnapPayloadTransaction,
    JnapResponseSingle,
    JnapResponseTransaction,
)
from .logger import Logger
from .mesh_attribute import AttributeAction, AttributeAuditEntry, MeshAttribute
from .mesh_entity import (
    DeviceEntity,
    EntityDataProperties,
    NodeEntity,
    NodeType,
)
from .redaction import redact
from .serialization import MeshSerialiser
from .timeouts import poll_with_yield

# endregion


_LOGGER: Logger = Logger(logging.getLogger(__name__))
_LOGGER_VERBOSE = Logger(logging.getLogger(f"{__name__}.verbose"))


class CapabilityScopedGroups(NamedTuple):
    """Representation of the groups of capabilities."""

    device: tuple[MeshCapability, ...]
    mesh: tuple[MeshCapability, ...]
    node: tuple[MeshCapability, ...]


class FirmwareUpdatePolicy(StrEnum):
    """Possible values for the firmware update policy."""

    AUTO = "AutomaticallyCheckAndInstall"
    MANUAL = "Manual"


class MacFilteringMode(StrEnum):
    """Possible values for the MAC filtering mode."""

    ALLOW = "Allow"
    DENY = "Deny"
    DISABLED = "Disabled"


class NightModeState(StrEnum):
    """Possible states for the night mode functionality."""

    ALWAYS = auto()
    NIGHT_MODE = auto()
    OFF = auto()


class ProcessTimerLabels(StrEnum):
    """Possible timers that can be stored."""

    ENTITIES_PROCESS_END = auto()
    ENTITIES_PROCESS_START = auto()
    MESH_SCOPED_GATHER_DETAILS_END = auto()
    MESH_SCOPED_GATHER_DETAILS_START = auto()
    MESH_SCOPED_PROCESS_DETAILS_START = auto()
    MESH_SCOPED_PROCESS_DETAILS_END = auto()
    NODE_SCOPED_GATHER_DETAILS_END = auto()
    NODE_SCOPED_GATHER_DETAILS_START = auto()
    NODE_SCOPED_PROCESS_DETAILS_END = auto()
    NODE_SCOPED_PROCESS_DETAILS_START = auto()
    REMEDIAL_WORK_END = auto()
    REMEDIAL_WORK_START = auto()


class ScheduledRebootInterval(StrEnum):
    """Representation of the available scheduled reboot intervals."""

    MONTHLY = "Monthly"
    WEEKLY = "Weekly"


class SpeedtestExitCode(StrEnum):
    """Possible exit codes for speedtest."""

    ABORTED = "AbortedByUser"
    EXCECUTION_ERROR = "SpeedTestExecutionError"
    NOT_AVAILABLE = "NotAvailable"
    SUCCESS = "Success"


class SpeedtestStatus(StrEnum):
    """Possible Speedtest statuses."""

    CHECKING_DOWNLOAD_SPEED = auto()
    CHECKING_LATENCY = auto()
    CHECKING_UPLOAD_SPEED = auto()
    DETECTING_SERVER = auto()
    NOT_RUNNING = auto()
    UNKNOWN = auto()


class MeshCapability(MeshSerialiser):
    """Representation of the capabilities implemented by this module."""

    _EXPORT_PROPERTIES = tuple(
        {
            "action_version",
            "action_uri",
            "can_run",
            "implemented_versions",
            "is_fallback_action",
            "is_fallback_service",
            "is_valid",
            "last_execute_utc",
            "remaining_rate_limit",
            "service_versions",
            "supported",
        }
    )

    def __init__(
        self,
        action_definition: ActionDefinition,
        mesh_details: MeshDetails | None = None,
        *,
        implemented_versions: tuple[int, ...] = (1,),
    ) -> None:
        """Initialise.

        :param action_definition:
        :param mesh_details:
        :param implemented_versions:
        """

        self._action_definition: ActionDefinition = action_definition
        self._implemented_versions: tuple[int, ...] = implemented_versions
        self._is_fallback_action: bool = False
        self._is_fallback_service: bool = False
        self._supported: bool | None = None
        self._is_valid: bool | None = None
        self._last_execute_utc: dt.datetime | None = None
        self._last_execute_monotonic: float | None = None
        self._mesh_details: MeshDetails | None = mesh_details
        self._service_versions: list[int] = []

        self._action_version: int = self._get_action_version()

    def __repr__(self) -> str:
        """Friendly represenation of the class."""

        return f"{self.__class__.__name__}: {self._action_definition.key}"

    def _get_action_version(self) -> int:
        """Calculate the action version to use."""

        self._is_fallback_action = False
        self._is_fallback_service = False

        service_versions = list(self.service_versions)
        if service_versions:
            minimum_service_version = min(item.service_version for item in self.action_definition.version_map)
            self._supported = max(service_versions) >= minimum_service_version
        else:
            self._supported = None

        ret: int = 1

        required_service_version: int = max(service_versions) if service_versions else 1
        latest_service_version: ActionVersionMap = max(
            (item for item in self._action_definition.version_map if item.service_version <= required_service_version),
            key=lambda item: item.service_version,
            default=ActionVersionMap(1, 1),
        )

        # the service we're using is a fallback because we don't have the required on available.
        if self._supported is not False and latest_service_version.service_version < required_service_version:
            self._is_fallback_service = True

        actual_version: int = (
            latest_service_version.action_version
            if latest_service_version.action_version in self._implemented_versions
            else max(
                (item for item in self._implemented_versions if item <= latest_service_version.action_version),
                default=1,
            )
        )

        # the action is a fallback if it isn't the same as the one from the service being used.
        # this likely because the action version for the slected service hasn't been implemented.
        if actual_version != latest_service_version.action_version:
            self._is_fallback_action = True

        ret = actual_version
        return ret

    @overload
    async def async_execute(
        self,
        *,
        node_address: str | None = None,
        payload: JnapPayloadTransaction,
        raise_on_error: bool = True,
        timeout: float | None = None,
        capabilities_by_uri: dict[str, MeshCapability] | None = None,
    ) -> JnapResponseTransaction: ...

    @overload
    async def async_execute(
        self,
        *,
        node_address: str | None = None,
        payload: JnapPayloadSingle | None = None,
        raise_on_error: bool = True,
        timeout: float | None = None,
        capabilities_by_uri: None = None,
    ) -> JnapResponseSingle: ...

    async def async_execute(
        self,
        *,
        capabilities_by_uri: dict[str, MeshCapability] | None = None,
        node_address: str | None = None,
        payload: JnapPayloadTransaction | JnapPayloadSingle | None = None,
        raise_on_error: bool = True,
        timeout: float | None = None,
    ) -> JnapResponseSingle | JnapResponseTransaction:
        """Execute the API request against the specified node.

        Capabability availablility is also updated. This only happens if the target node is the
        primary node. It is assumed that all child nodes will support the subset of actions that
        could be targeted at them.

        :param capabilities_by_uri: Mapping of capbilities by thir URI to ensure vaailablity updates
        for transactions
        :param node_address: The node to send the request to will default to the primary node if
        not supplied
        :param payload: The relevant payload for the action
        :param raise_on_error: Raise an error if one is found
        :param timeout: timeout to apply to the request
        """

        def get_limit_detail(cap):
            return {"action": cap.action_definition.key, "time_remaining": cap.remaining_rate_limit}

        # check if the action is rate limited - JNAP single
        if self.last_execute_utc and self.action_definition.rate_limit_secs and not self.can_run:
            raise MeshActionRateLimited([get_limit_detail(self)], self.remaining_rate_limit)

        # check if any action URI is rate limited - JNAP transaction
        if capabilities_by_uri:
            rate_limited_txn_actions = [
                capabilities_by_uri[p["action"]]
                for p in cast(JnapPayloadTransaction, payload)
                if p.get("action") in capabilities_by_uri and not capabilities_by_uri[p["action"]].can_run
            ]
            if rate_limited_txn_actions:
                details = [get_limit_detail(cap) for cap in rate_limited_txn_actions]
                max_limit = max((cap.remaining_rate_limit or -1 for cap in rate_limited_txn_actions), default=-1)
                raise MeshActionRateLimited(details, max_limit)

        ret: JnapResponseTransaction | JnapResponseSingle = {}
        if self._mesh_details is None:
            raise ValueError("mesh has not been set")

        req: api.Request = api.Request(
            action=self.action_uri,
            password=self._mesh_details.password,
            payload=payload or {},
            raise_on_error=raise_on_error,
            session=self._mesh_details.session,
            target=node_address or self._mesh_details.host,
            username=self._mesh_details.user,
            enable_redaction=self._mesh_details.redact,
            supplementary_redactions=self._mesh_details.supplementary_redactions,
        )
        try:
            req_timeout: float = self._mesh_details.request_timeout if timeout is None else timeout
            resp: api.Response = await req.execute(timeout=req_timeout)
            items = resp.items
            if isinstance(req.payload, dict):  # JnapResponseSingle
                _data = items[0] if items else None
                if _data is not None:
                    ret = _data
            else:  # JnapResponseTransaction
                ret_list: list[dict[str, Any]] = []
                for response_payload, response_data in zip(req.payload, items, strict=True):
                    if not isinstance(response_data, dict):
                        continue

                    action_uri: str | None = response_payload.get("action")
                    if (
                        action_uri is not None
                        and capabilities_by_uri is not None
                        and (cap := capabilities_by_uri.get(action_uri)) is not None
                    ):
                        cap.mark_as_valid()
                        cap.mark_executed_time()

                    ret_list.append(response_data)

                ret = cast(JnapResponseTransaction, ret_list)
            self.mark_as_valid()
            self.mark_executed_time()
        except MeshActionUnknown as exc:
            _LOGGER_VERBOSE.debug("unknown action found: %s", exc.action)
            if exc.action == self.action_uri:  # singlular request
                if node_address is None:
                    self.mark_as_invalid()
            else:  # transaction
                if (
                    node_address is None
                    and capabilities_by_uri is not None
                    and (cap := capabilities_by_uri.get(exc.action)) is not None
                ):
                    cap.mark_as_invalid()
            raise

        return ret

    def mark_executed_time(self) -> None:
        """Stamp the time the capability was executed."""

        self._last_execute_monotonic = time.monotonic()
        self._last_execute_utc = dt.datetime.now(dt.UTC)

    def mark_as_invalid(self) -> None:
        """Mark the capability as invalid."""

        self._is_valid = False

    def mark_as_valid(self) -> None:
        """Mark the capability as valid."""

        self._is_valid = True

    def reset_validity(self) -> None:
        """Reset the capability validity so it can be tested again."""

        self._is_valid = None

    def set_mesh_details(self, mesh_details: MeshDetails) -> None:
        """Update the details of the mesh."""

        self._mesh_details = mesh_details

    @property
    def action_definition(self) -> ActionDefinition:
        """Return the action definition."""

        return self._action_definition

    @property
    def action_version(self) -> int:
        """Retrieve the action version that will be used for the capability."""

        return self._action_version

    @property
    def action_uri(self) -> str:
        """Return a string representing the best action URI to use."""

        action_version: int = self.action_version
        ret: str = (
            f"{self._action_definition.action_base}{action_version}"
            if action_version != 1
            else self._action_definition.action_base
        )

        return ret

    @property
    def can_run(self) -> bool:
        """Return whether a capability can be executed or not."""

        is_rate_limited = (
            self._last_execute_monotonic
            and self.action_definition.rate_limit_secs
            and time.monotonic() - self._last_execute_monotonic < self.action_definition.rate_limit_secs
        )

        return not is_rate_limited

    @property
    def implemented_versions(self) -> tuple[int, ...]:
        """Return the implemented versions of the action."""

        return self._implemented_versions

    @property
    def is_fallback_action(self) -> bool:
        """Return whether the action has been determined by fallback.

        Considered `True` if the selected action is not the action that is defined by
        the selected service. Strictly speaking this isn't an issue, it just might mean
        that all the information or functionality offered is not being used or hasn't
        been implemented.
        """

        return self._is_fallback_action

    @property
    def is_fallback_service(self) -> bool:
        """Return whether the service has been determined by fallback.

        Considered `True` if the discovered service has no entry in the version map.
        This isn't an issue, it could just be that the service hasn't implemented any changes
        to the action.
        """

        return self._is_fallback_service

    @property
    def supported(self) -> bool | None:
        """Return whether the advertised service versions support this capability."""

        return self._supported

    @property
    def is_valid(self) -> bool | None:
        """Return whether a capability is valid.

        :returns: `True` valid. `False` not valid. `None` not tested.
        """

        return self._is_valid

    @property
    def last_execute_utc(self) -> dt.datetime | None:
        """Return when the action was last executed in the UTC timezone."""

        return self._last_execute_utc

    @property
    def remaining_rate_limit(self) -> int:
        """Return the remaining time left of the rate limiter.

        `-1` is returned if conditions for calculation are invalid.
        """

        if not self.last_execute_utc or not self.action_definition.rate_limit_secs:
            return -1

        return math.ceil(
            (
                self.last_execute_utc
                + dt.timedelta(seconds=self.action_definition.rate_limit_secs)
                - dt.datetime.now(dt.UTC)
            ).total_seconds()
        )

    @property
    def service_versions(self) -> Iterable[int]:
        """Retrieve the available service versions for the capability."""

        return self._service_versions

    @service_versions.setter
    def service_versions(self, value: Iterable[int]) -> None:
        """Update the services versions for the capability."""

        self._service_versions = list(value)
        self._action_version = self._get_action_version()


@dataclass(slots=True)
class MeshDetails:
    """Details of the mesh being connected to."""

    host: str
    request_timeout: float
    session: ClientSession
    user: str
    password: str = ""
    redact: bool = True
    supplementary_redactions: dict[str, set[str]] | None = None

    def __repr__(self) -> str:
        """Friendly string representation of the class.

        :return: Concatenation of the class name and the specified host,
        """
        return f"{self.__class__.__name__}: {self.host}"


@dataclass(frozen=True, slots=True)
class SpeedtestResult(MeshSerialiser):
    """Representation of the results of a speedtest."""

    _EXPORT_PROPERTIES = tuple(
        {
            "download_bandwidth",
            "exit_code",
            "friendly_status",
            "latency",
            "result_id",
            "server_id",
            "timestamp",
            "upload_bandwidth",
        }
    )

    timestamp: dt.datetime
    download_bandwidth: int
    exit_code: SpeedtestExitCode
    friendly_status: SpeedtestStatus = field(init=False)
    latency: int
    result_id: int
    server_id: str
    upload_bandwidth: int

    def __post_init__(self):
        """Derive a friendly status from the available results."""

        _friendly_status: SpeedtestStatus = SpeedtestStatus.UNKNOWN
        if self.exit_code == SpeedtestExitCode.NOT_AVAILABLE:
            if self.server_id == "0":
                _friendly_status = SpeedtestStatus.DETECTING_SERVER
            elif self.latency == 0:
                _friendly_status = SpeedtestStatus.CHECKING_LATENCY
            elif self.download_bandwidth == 0:
                _friendly_status = SpeedtestStatus.CHECKING_DOWNLOAD_SPEED
            elif self.upload_bandwidth == 0:
                _friendly_status = SpeedtestStatus.CHECKING_UPLOAD_SPEED
        else:
            _friendly_status = SpeedtestStatus.NOT_RUNNING

        object.__setattr__(self, "friendly_status", _friendly_status)


def _process_speedtest_results(results: dict[str, Any]) -> SpeedtestResult:
    """Build a SpeedtestResult object from the provisded results."""

    if "speedTestResult" not in results:
        raise ValueError

    result_set: dict[str, Any] = results.get("speedTestResult", {})
    props: dict[str, Any] = {
        "download_bandwidth": result_set.get("downloadBandwidth"),
        "exit_code": SpeedtestExitCode(
            result_set.get("exitCode") if result_set.get("exitCode") != "Unavailable" else "NotAvailable"
        ),
        "latency": result_set.get("latency"),
        "result_id": result_set.get("resultID"),
        "server_id": result_set.get("serverID"),
        "timestamp": (
            dt.datetime.fromisoformat(results.get("timestamp", ""))
            if results.get("timestamp") is not None
            else dt.datetime.min.replace(tzinfo=dt.UTC)
        ),
        "upload_bandwidth": result_set.get("uploadBandwidth"),
    }
    return SpeedtestResult(**props)


def needs_auth_and_refresh[F: Callable[..., Any]](func: F) -> F:
    """Ensure that async_authenticate_and_refresh has been executed."""

    @functools.wraps(func)
    def wrapper(self: Mesh, *args: Any, **kwargs: Any) -> Any:
        """Wrap the required function."""
        if not getattr(self, "_Mesh__initialise_executed", None):
            raise MeshNeedsAuthAndRefresh from None
        return func(self, *args, **kwargs)

    return cast(F, wrapper)


SpeedtestStateCallback = Callable[[SpeedtestResult], None | Awaitable[None]]


_ACTION_BY_SERVICE: Final[Mapping[str, tuple[ActionDefinition, ...]]] = MappingProxyType(
    {
        name: tuple(obj for obj in Actions.values() if obj.service_base == name)
        for name in {obj.service_base for obj in Actions.values()}
    }
)


@dataclass(frozen=True, slots=True)
class DhcpLease(MeshSerialiser):
    """Representation of a DHCP lease."""

    _EXPORT_PROPERTIES = tuple(
        {
            "client_id",
            "expires",
            "hostname",
            "ip",
            "mac",
        }
    )

    client_id: str
    expires: dt.datetime
    hostname: str
    ip: str
    mac: str


@dataclass(frozen=True, slots=True)
class DhcpReservation(MeshSerialiser):
    """Representation of a DHCP reservation record."""

    _EXPORT_PROPERTIES = tuple(
        {
            "description",
            "ip",
            "mac",
        }
    )

    description: str
    ip: str
    mac: str


@dataclass(frozen=True)
class MeshSnapshot(MeshSerialiser):
    """Point in time properties of the Mesh."""

    _capabilities: MappingProxyType[ActionKey, MeshCapability] = field(repr=False, compare=False)
    _disable_redaction: bool = field(repr=False, compare=False)
    _discovered_devices: tuple[DeviceEntity | NodeEntity, ...] = field(repr=False, compare=False)
    _gather_timings: MappingProxyType[str, float] = field(repr=False, compare=False)
    _supplementary_redactions: MappingProxyType[str, Iterable[str]] | None = field(repr=False, compare=False)
    _values: MappingProxyType[ActionKey, Any] = field(repr=False, compare=False)

    _EXPORT_PROPERTIES = tuple(
        {
            "capabilities",
            "check_for_update_status",
            "client_steering_enabled",
            "devices",
            "dhcp_enabled",
            "dhcp_reservations",
            "express_forwarding_enabled",
            "express_forwarding_supported",
            "firmware_update_setting",
            "guest_wifi_details",
            "guest_wifi_enabled",
            "homekit_enabled",
            "homekit_paired",
            "is_channel_scan_running",
            "is_in_bridge_mode",
            "last_gather_details",
            "mac_filtering_addresses",
            "mac_filtering_enabled",
            "mac_filtering_mode",
            "mlo_state",
            "night_mode",
            "node_steering_enabled",
            "nodes",
            "parental_control_enabled",
            "scheduled_reboot_enabled",
            "scheduled_reboot_interval",
            "sip_enabled",
            "speedtest_latest_complete",
            "speedtest_results",
            "storage_available",
            "storage_settings",
            "upnp_allow_change_settings",
            "upnp_allow_disable_internet",
            "upnp_enabled",
            "wan_dns",
            "wan_ip",
            "wan_mac",
            "wan_status",
            "wps_state",
        }
    )

    def __init__(
        self,
        available_capabilities: Mapping[ActionKey, MeshCapability],
        gathered_details: Mapping[ActionKey, Any],
        discovered_devices: tuple[DeviceEntity | NodeEntity, ...],
        gather_timings: Mapping[str, float],
        *,
        disable_redaction: bool,
        supplemetary_redactions: Mapping[str, set[str]] | None,
    ) -> None:
        # using object.__setattr__ because the class is frozen
        object.__setattr__(self, "_capabilities", MappingProxyType(dict(available_capabilities)))
        object.__setattr__(self, "_disable_redaction", disable_redaction)
        object.__setattr__(self, "_discovered_devices", discovered_devices)
        object.__setattr__(self, "_gather_timings", MappingProxyType(dict(gather_timings)))
        object.__setattr__(
            self,
            "_supplementary_redactions",
            MappingProxyType(dict(supplemetary_redactions)) if supplemetary_redactions else None,
        )
        object.__setattr__(self, "_values", MappingProxyType(dict(gathered_details)))

    def _find_capability(self, capability: ActionKey) -> MeshCapability | None:
        """Find a mesh capability without raising an exception.

        :param capability: The capability to look up.
        :return: The matching supported MeshCapability, or None if it is unavailable or invalid.
        """
        cap = self._capabilities.get(capability)
        return cap if cap and cap.supported is not False and cap.is_valid is not False else None

    def _require_capability(self, capability: ActionKey, *, attribute_name: str) -> None:
        """Require a mesh capability for a public attribute.

        :param capability: The capability required by the attribute.
        :param attribute_name: The public attribute name exposed by the property.
        :raises AttributeError: If the required capability is not available.
        """
        if self._find_capability(capability) is None:
            raise AttributeError(f"{type(self).__name__} has no attribute {attribute_name!r}")

    def get_action_data(self, *, disable_redaction: bool = False) -> dict[ActionKey, Any]:
        """Retrieve the action data and optionally redact (redacted by default).

        In contrast to `MeshSnapshot.to_dict()` the underlying JNAP data (keyed by the action key) is returned.
        If you only intended to retrieve a representation of the MeshSnapshot object then you should use `MeshSnapshot.to_dict()`.

        :param disable_redaction: `True` to return an unredacted value; default `False`.
        :returns: A dictionary containing the details used for building the snapshot with optional redaction.
        """

        values = copy.deepcopy(dict(self._values))
        if disable_redaction or self._disable_redaction:
            return values

        ret: dict[ActionKey, Any] = {}
        for action_key, data in values.items():
            redactions = build_action_redactions(Actions, action_key, self._supplementary_redactions)
            ret[action_key] = redact(data, redactions)

        return ret

    @property
    def capabilities(self) -> tuple[Mapping[str, Any], ...]:
        """Get the list of detected capabilities and their support status.

        :return: Tuple of detected mesh capabilities.
        """
        return tuple(
            MappingProxyType(
                {
                    "key": cap_key,
                    "action_version": cap.action_version,
                    "can_run": cap.can_run,
                    "fallback_action": cap.is_fallback_action,
                    "fallback_service": cap.is_fallback_service,
                    "supported": cap.supported,
                    "is_valid": cap.is_valid,
                    "last_executed_utc": cap.last_execute_utc.isoformat() if cap.last_execute_utc else None,
                    "rate_limit_secs": cap.action_definition.rate_limit_secs,
                }
            )
            for cap_key, cap in sorted(self._capabilities.items())
        )

    @property
    def check_for_update_status(self) -> MeshAttribute[bool | None]:
        """Get the state of checking for an update as at the last time details were gathered.

        :return: True if checking for update.
        """
        cap_name = "GET_UPDATE_FIRMWARE_STATE"
        self._require_capability(cap_name, attribute_name="check_for_update_status")

        node_results = self._values.get(cap_name, {}).get("firmwareUpdateStatus", [])
        is_checking = any("pendingOperation" in node for node in node_results)

        return MeshAttribute[bool | None](is_checking, (AttributeAuditEntry(cap_name, is_checking),))

    @property
    def client_steering_enabled(self) -> MeshAttribute[bool | None]:
        """Return if client steering is enabled.

        :return: True if enabled, False otherwise.
        """

        cap_name: ActionKey = "GET_TOPOLOGY_OPTIMISATION_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="client_steering_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isClientSteeringEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def devices(self) -> tuple[DeviceEntity, ...]:
        """Get the devices in the mesh.

        The list will be returned in alphabetical order based on the device name.
        N.B. this will not include the nodes.

        :return: A tuple containing `DeviceEntity` objects
        """
        ret: list[DeviceEntity] = [device for device in self._discovered_devices if isinstance(device, DeviceEntity)]
        ret = sorted(ret, key=lambda device: str(device.name))
        return tuple(ret)

    @property
    def dhcp_client_list(self) -> MeshAttribute[tuple[DhcpLease, ...]]:
        """Get the DHCP clients list.

        :return: A tuple contianing `DhcpLease` objects.
        """

        cap_name: ActionKey = "GET_DHCP_CLIENT_LIST"
        self._require_capability(
            cap_name,
            attribute_name="dhcp_client_list",
        )

        attr: list[dict[str, str]] = self._values.get(cap_name, {}).get("leases", [])
        ret = [
            DhcpLease(
                client_id=lease.get("clientID", ""),
                expires=dt.datetime.fromisoformat(lease.get("expiration", "")).astimezone(tz=dt.UTC),
                hostname=lease.get("hostName", ""),
                ip=lease.get("ipAddress", ""),
                mac=lease.get("macAddress", ""),
            )
            for lease in attr
        ]

        return MeshAttribute[tuple[DhcpLease, ...]](tuple(ret), (AttributeAuditEntry(cap_name, attr),))

    @property
    def dhcp_enabled(self) -> MeshAttribute[bool | None]:
        """Return if DHCP is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_LAN_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="dhcp_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isDHCPEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def dhcp_reservations(self) -> MeshAttribute[tuple[DhcpReservation, ...]]:
        """Return the DHCP reservations.

        :return: Iterable of DHCP reservation details
        """

        cap_name: ActionKey = "GET_LAN_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="dhcp_reservations",
        )

        reservations: list[dict[str, str]] = (
            self._values.get(cap_name, {}).get("dhcpSettings", {}).get("reservations", [])
        )

        ret = [
            DhcpReservation(
                description=str(res["description"]),
                ip=str(res["ipAddress"]),
                mac=str(res["macAddress"]),
            )
            for res in reservations
            if all(res.get(k) for k in ("description", "ipAddress", "macAddress"))
        ]

        return MeshAttribute[tuple[DhcpReservation, ...]](tuple(ret), (AttributeAuditEntry(cap_name, ret),))

    @property
    def express_forwarding_enabled(self) -> MeshAttribute[bool | None]:
        """Return whether Express Forwarding is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_EXPRESS_FORWARDING"
        self._require_capability(
            cap_name,
            attribute_name="express_forwarding_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isExpressForwardingEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def express_forwarding_supported(self) -> MeshAttribute[bool | None]:
        """Return whether Express Forwarding is supported.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_EXPRESS_FORWARDING"
        self._require_capability(
            cap_name,
            attribute_name="express_forwarding_supported",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isExpressForwardingSupported")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def firmware_update_setting(self) -> MeshAttribute[FirmwareUpdatePolicy | None]:
        """Get the current setting for firmware updates.

        :return: Policy used for updating firmware on the Mesh.
        """

        cap_name: ActionKey = "GET_UPDATE_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="firmware_update_setting",
        )

        ret: FirmwareUpdatePolicy | None = None
        attr: str | None = self._values.get(cap_name, {}).get("updatePolicy")
        if attr is not None:
            ret = FirmwareUpdatePolicy(attr)

        return MeshAttribute[FirmwareUpdatePolicy | None](ret, (AttributeAuditEntry(cap_name, ret),))

    @property
    def guest_wifi_enabled(self) -> MeshAttribute[bool | None]:
        """Get the state of the guest Wi-Fi.

        :return: True if enabled
        """

        cap_name: ActionKey = "GET_GUEST_NETWORK_INFO"
        self._require_capability(
            cap_name,
            attribute_name="guest_wifi_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isGuestNetworkEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def guest_wifi_details(self) -> MeshAttribute[tuple[Mapping[str, str], ...]]:
        """Get the guest network Wi-Fi details.

        :return: A list of dictionaries containing the SSID and band for the networks
        """

        cap_name: ActionKey = "GET_GUEST_NETWORK_INFO"
        self._require_capability(
            cap_name,
            attribute_name="guest_wifi_details",
        )

        radios: list[dict[str, str | bool]] = self._values.get(cap_name, {}).get("radios", [])

        ret: list[dict[str, str]] = [
            {
                "ssid": cast(str, radio.get("guestSSID")),
                "band": cast(str, radio.get("radioID", "")).split("_")[-1],
            }
            for radio in radios
        ]
        return MeshAttribute[tuple[Mapping[str, str], ...]](tuple(ret), (AttributeAuditEntry(cap_name, ret),))

    @property
    def homekit_enabled(self) -> MeshAttribute[bool | None]:
        """Return if the HomeKit integration is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_HOMEKIT_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="homekit_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def homekit_paired(self) -> MeshAttribute[bool | None]:
        """Return if the HomeKit integration is paired.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_HOMEKIT_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="homekit_paired",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isPaired")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def is_channel_scan_running(self) -> MeshAttribute[bool | None]:
        """Get the current state of channel scanning.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_CHANNEL_SCAN_STATUS"
        self._require_capability(
            cap_name,
            attribute_name="is_channel_scan_running",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isRunning")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def is_in_bridge_mode(self) -> MeshAttribute[bool | None]:
        """Return whether the mesh is in bridge mode or not."""

        cap_name: ActionKey = "GET_WAN_INFO"
        self._require_capability(
            cap_name,
            attribute_name="is_in_bridge_mode",
        )

        attr: bool = self._values.get(cap_name, {}).get("detectedWANType", "").lower() == "bridge"

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def last_gather_details(self) -> tuple[tuple[str, float], ...]:
        """Return some timings about when the details were gathered.

        All times are epoch and are approximate.
        """

        ret: list[tuple[str, float]] = list(self._gather_timings.items())
        ret = sorted(ret, key=lambda itm: itm[1])
        return tuple(ret)

    @property
    def mac_filtering_addresses(self) -> MeshAttribute[tuple[str, ...]]:
        """Get addresses that are configured for MAC filtering.

        :return: list of MAC addresses
        """

        cap_name: ActionKey = "GET_MAC_FILTERING_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="mac_filtering_addresses",
        )

        attr: list[str] = self._values.get(cap_name, {}).get("macAddresses", [])

        return MeshAttribute[tuple[str, ...]](tuple(attr), (AttributeAuditEntry(cap_name, attr),))

    @property
    def mac_filtering_enabled(self) -> MeshAttribute[bool | None]:
        """Return if MAC filtering is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_MAC_FILTERING_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="mac_filtering_enabled",
        )

        attr: bool = self._values.get(cap_name, {}).get("macFilterMode", "").lower() != "disabled"

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def mac_filtering_max_addresses(self) -> MeshAttribute[int | None]:
        """Return the maximum number of MAC addresses that can be in the filter list.

        :return:
        """

        cap_name: ActionKey = "GET_MAC_FILTERING_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="mac_filtering_enabled",
        )

        attr: int | None = self._values.get(cap_name, {}).get("maxMACAddresses")

        return MeshAttribute[int | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def mac_filtering_mode(self) -> MeshAttribute[MacFilteringMode | None]:
        """Return the MAC filtering mode.

        :return: string containing the filtering mode
        """

        cap_name: ActionKey = "GET_MAC_FILTERING_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="mac_filtering_mode",
        )

        ret: MacFilteringMode | None = None
        _mode: str | None = self._values.get(cap_name, {}).get("macFilterMode")
        if _mode is not None:
            ret = MacFilteringMode(_mode)

        return MeshAttribute[MacFilteringMode | None](ret, (AttributeAuditEntry(cap_name, ret),))

    @property
    def mlo_state(self) -> MeshAttribute[bool | None]:
        """Retrieve the state of MLO.

        :return: True if enabled, False if disabled and None if not supported.
        """

        cap_name: ActionKey = "GET_MLO_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="mlo_state",
        )

        ret: bool | None = None
        attr: dict[str, bool] | None = self._values.get(cap_name)
        if attr is not None:
            ret = attr.get("isMLOEnabled")

        return MeshAttribute[bool | None](ret, (AttributeAuditEntry(cap_name, ret),))

    @property
    def night_mode(self) -> MeshAttribute[NightModeState | None]:
        """Return whether night mode is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_LED_NIGHT_MODE"
        self._require_capability(
            cap_name,
            attribute_name="night_mode",
        )

        ret: NightModeState | None = None
        attr: dict[str, bool | int] | None = self._values.get(cap_name)

        if attr is not None:
            if not attr.get("Enable", False):
                ret = NightModeState.OFF
            else:
                if attr.get("StartingTime") == 0 and attr.get("EndingTime") == 24:
                    ret = NightModeState.ALWAYS
                elif attr.get("StartingTime") == 20 and attr.get("EndingTime") == 8:
                    ret = NightModeState.NIGHT_MODE

        return MeshAttribute[NightModeState | None](ret, (AttributeAuditEntry(cap_name, ret),))

    @property
    def node_steering_enabled(self) -> MeshAttribute[bool | None]:
        """Return if node steering is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_TOPOLOGY_OPTIMISATION_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="node_steering_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isNodeSteeringEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def nodes(self) -> tuple[NodeEntity, ...]:
        """Get the nodes in the mesh.

        The return is sorted in alphabetical order based on node name.

        :return: A tuple of NodeEntity objects
        """
        ret: list[NodeEntity] = [node for node in self._discovered_devices if isinstance(node, NodeEntity)]

        ret = sorted(ret, key=lambda node: str(node.name))
        return tuple(ret)

    @property
    def parental_control_enabled(self) -> MeshAttribute[bool | None]:
        """Get the state of the Parental Control feature.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_PARENTAL_CONTROL_INFO"
        self._require_capability(
            cap_name,
            attribute_name="parental_control_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isParentalControlEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def scheduled_reboot_enabled(self) -> MeshAttribute[bool | None]:
        """Get the state of the Scheduled Reboot feature.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_SCHEDULED_REBOOT_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="scheduled_reboot_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isScheduledRebootEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def scheduled_reboot_interval(self) -> MeshAttribute[ScheduledRebootInterval | None]:
        """Get the interval for the Scheduled Reboot feature.

        :return: value representing the interval
        """

        cap_name: ActionKey = "GET_SCHEDULED_REBOOT_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="scheduled_reboot_interval",
        )

        ret: ScheduledRebootInterval | None = None
        attr: dict[str, Any] = self._values.get(cap_name, {}).get("rebootInterval")
        if attr is not None:
            ret = ScheduledRebootInterval(attr)

        return MeshAttribute[ScheduledRebootInterval | None](ret, (AttributeAuditEntry(cap_name, attr),))

    @property
    def sip_enabled(self) -> MeshAttribute[bool | None]:
        """Return whether SIP is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_ALG_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="sip_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isSIPEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def speedtest_latest_complete(self) -> MeshAttribute[SpeedtestResult | None]:
        """Return the most recent completed speedtest result."""

        cap_name: ActionKey = "GET_SPEEDTEST_RESULTS"
        results = self.speedtest_results.value

        latest_result = max(
            results,
            key=lambda result: result.timestamp,
            default=None,
        )

        return MeshAttribute(latest_result, (AttributeAuditEntry(cap_name, latest_result),))

    @property
    def speedtest_results(self) -> MeshAttribute[tuple[SpeedtestResult, ...]]:
        """Return the available speedtest results."""

        cap_name: ActionKey = "GET_SPEEDTEST_RESULTS"

        self._require_capability(
            cap_name,
            attribute_name="speedtest_results",
        )

        raw_results: list[dict[str, Any]] = self._values.get(cap_name, {}).get("healthCheckResults", [])

        results: list[SpeedtestResult] = []

        for raw_result in raw_results:
            result = _process_speedtest_results(raw_result)
            if result is not None:
                results.append(result)

        ret = tuple(results)

        return MeshAttribute(ret, (AttributeAuditEntry(cap_name, ret),))

    @property
    def storage_available(self) -> MeshAttribute[tuple[Mapping[str, Any], ...]]:
        """Get available shared partitions.

        :return: List of the available storage devices and their properties
        """

        cap_name: ActionKey = "GET_STORAGE_PARTITIONS"
        self._require_capability(
            cap_name,
            attribute_name="storage_available",
        )

        ret: list[dict[str, Any]] = []
        node: NodeEntity | None
        device: dict[str, Any]
        storage_available = self._values.get(cap_name, {})

        for storage_node in storage_available.get("storageNodes", []):
            for device in storage_node.get("storageDevices", []):
                for partition in device.get("partitions", []):
                    if (
                        node := next(
                            (_n for _n in self.nodes if _n.unique_id == storage_node.get("deviceID")),
                            None,
                        )
                    ) is not None:
                        used_percent: int | None = None
                        with contextlib.suppress(ZeroDivisionError):
                            used_percent = round(
                                (partition.get("usedKB") / partition.get("availableKB")) * 100,
                                2,
                            )
                        ret.append(
                            {
                                "available_kb": partition.get("availableKB"),
                                "ip": next(
                                    (adapter.ip for adapter in node.adapter_info.value if adapter.ip),
                                    None,
                                ),
                                "label": partition.get("label"),
                                "last_checked": storage_node.get("timestamp"),
                                "used_kb": partition.get("usedKB"),
                                "used_percent": used_percent,
                            }
                        )

        return MeshAttribute[tuple[Mapping[str, Any], ...]](tuple(ret), (AttributeAuditEntry(cap_name, ret),))

    @property
    def storage_settings(self) -> MeshAttribute[dict[str, Any]]:
        """Get the settings for shared partitions.

        :return: dictionary of the storage settings
        """

        cap_name: ActionKey = "GET_STORAGE_SMB_SERVER"
        self._require_capability(
            cap_name,
            attribute_name="storage_settings",
        )

        attr: dict[str, Any] = self._values.get(cap_name, {})

        return MeshAttribute[dict[str, Any]](
            {"anonymous_access": attr.get("isAnonymousAccessEnabled")},
            (AttributeAuditEntry(cap_name, attr),),
        )

    @property
    def upnp_enabled(self) -> MeshAttribute[bool | None]:
        """Return whether UPnP is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_UPNP_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="upnp_enabled",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("isUPnPEnabled")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def upnp_allow_change_settings(self) -> MeshAttribute[bool | None]:
        """Return whether users can change settings when UPnP is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_UPNP_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="upnp_allow_change_settings",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("canUsersConfigure")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def upnp_allow_disable_internet(self) -> MeshAttribute[bool | None]:
        """Return whether users can change disable the Internet when UPnP is enabled.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_UPNP_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="upnp_allow_disable_internet",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("canUsersDisableWANAccess")

        return MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def wan_dns(self) -> MeshAttribute[tuple[str, ...]]:
        """Get the WAN DNS servers.

        :return: A list containing the IP addresses of the WAN DNS servers
        """

        cap_name: ActionKey = "GET_WAN_INFO"
        self._require_capability(
            cap_name,
            attribute_name="wan_dns",
        )

        attr: dict[str, Any] = self._values.get(cap_name, {})
        ret = [val for key, val in attr.get("wanConnection", {}).items() if key.startswith("dnsServer")]

        return MeshAttribute[tuple[str, ...]](tuple(ret), (AttributeAuditEntry(cap_name, ret),))

    @property
    def wan_ip(self) -> MeshAttribute[str | None]:
        """Get the WAN IP address.

        :return: A string containing the IP address for the WAN
        """

        cap_name: ActionKey = "GET_WAN_INFO"
        self._require_capability(
            cap_name,
            attribute_name="wan_ip",
        )

        attr = self._values.get(cap_name, {}).get("wanConnection", {}).get("ipAddress")

        return MeshAttribute[str | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def wan_mac(self) -> MeshAttribute[str | None]:
        """Get the WAN MAC.

        :return: A string containing the MAC address for the WAN adapter
        """

        cap_name: ActionKey = "GET_WAN_INFO"
        self._require_capability(
            cap_name,
            attribute_name="wan_mac",
        )

        attr = self._values.get(cap_name, {}).get("macAddress")

        return MeshAttribute[str | None](attr, (AttributeAuditEntry(cap_name, attr),))

    @property
    def wan_status(self) -> MeshAttribute[bool | None]:
        """Get the status of the WAN.

        :return: True if connected, False if not
        """

        cap_name: ActionKey = "GET_WAN_INFO"
        self._require_capability(
            cap_name,
            attribute_name="wan_status",
        )

        ret: bool | None = None
        attr = self._values.get(cap_name, {}).get("wanStatus")
        if attr:
            ret = attr.lower() == "connected"

        return MeshAttribute[bool | None](ret, (AttributeAuditEntry(cap_name, attr),))

    @property
    def wps_state(self) -> MeshAttribute[bool | None]:
        """Return if WPS is enabled or not.

        :return: True if enabled, False otherwise
        """

        cap_name: ActionKey = "GET_WPS_SERVER_SETTINGS"
        self._require_capability(
            cap_name,
            attribute_name="wps_state",
        )

        attr: bool | None = self._values.get(cap_name, {}).get("enabled")
        ret: MeshAttribute[bool | None] = MeshAttribute[bool | None](attr, (AttributeAuditEntry(cap_name, attr),))

        return ret


class Mesh:
    """Representation of the Velop Mesh."""

    # set the default capabilities, these should be set for capabilities that are used early (typically without auth requirements)
    # and for those capabilities where multiple implemented versions exist.
    _BOOTSTRAP_CAPABILITIES: Mapping[ActionKey, MeshCapability] = {
        "CHECK_PASSWORD": MeshCapability(
            Actions.CHECK_PASSWORD,
            implemented_versions=(1, 2, 3),
        ),
        "GET_DEVICE_INFO": MeshCapability(
            action_definition=Actions.GET_DEVICE_INFO,
        ),
        "GET_DEVICE_MODE": MeshCapability(
            Actions.GET_DEVICE_MODE,
        ),
        "GET_DEVICES": MeshCapability(
            Actions.GET_DEVICES,
            implemented_versions=(3,),
        ),
        "GET_GUEST_NETWORK_INFO": MeshCapability(
            Actions.GET_GUEST_NETWORK_INFO,
            implemented_versions=(2,),
        ),
        "GET_NETWORK_CONNECTIONS": MeshCapability(
            Actions.GET_NETWORK_CONNECTIONS,
            implemented_versions=(2,),
        ),
        "GET_TOPOLOGY_OPTIMISATION_SETTINGS": MeshCapability(
            Actions.GET_TOPOLOGY_OPTIMISATION_SETTINGS,
            implemented_versions=(1, 2),
        ),
        "GET_WAN_INFO": MeshCapability(
            Actions.GET_WAN_INFO,
            implemented_versions=(1, 3),
        ),
        "SET_GUEST_NETWORK": MeshCapability(
            Actions.SET_GUEST_NETWORK,
            implemented_versions=(2,),
        ),
        "SET_LED_NIGHT_MODE": MeshCapability(
            Actions.SET_LED_NIGHT_MODE,
            implemented_versions=(2,),
        ),
    }

    def __init__(
        self,
        node: str,
        password: str,
        request_timeout: int = 10,
        session: ClientSession | None = None,
        *,
        username: str = "admin",
        disable_redaction: bool = False,
        supplementary_redactions: dict[str, set[str]] | None = None,
    ) -> None:
        """Initialise the Mesh.

        :param node: The node we should make a connection to
        :param password: password to use
        :param request_timeout: number of seconds to time out the request; default 10s
        :param session: session to use in for interacting with the Mesh
        :param username: username to use; default admin
        :param disable_redaction: `True` to disable redaction during the usage session; default `False`
          - applies to JNAP traffic and `MeshSnapshot` action data retrieval
        """

        self._capabilities: Mapping[ActionKey, MeshCapability] = copy.deepcopy(type(self)._BOOTSTRAP_CAPABILITIES)
        self._disable_redaction: bool = disable_redaction
        self._last_snapshot: MeshSnapshot | None = None
        self._password: str = password
        self._supplementary_redactions: dict[str, set[str]] | None = supplementary_redactions

        __session: ClientSession = session if session is not None else self.__create_session()
        self.__mesh_details: MeshDetails = MeshDetails(
            host=node,
            redact=not disable_redaction,
            request_timeout=request_timeout,
            session=__session,
            supplementary_redactions=supplementary_redactions,
            user=username,
        )

        for cap in self._capabilities.values():
            cap.set_mesh_details(self.__mesh_details)

        self.__initialise_executed: bool = False
        self.__last_gather_details: dict[str, float] = {}
        self.__passed_session: bool = isinstance(session, ClientSession)

        _LOGGER.debug(
            "session was passed in: %s",
            "yes" if self.__passed_session else "no",
        )

        _LOGGER.debug(
            "%s version: %s",
            __package__,
            __version__,
        )
        _LOGGER.debug(
            "initialised mesh for %s with request timeout %ss",
            self.__mesh_details.host,
            self.__mesh_details.request_timeout,
        )

    async def __aenter__(self) -> Self:
        """Asynchronous enter magic method."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Asynchronous exit magic method."""
        await self.async_close()

    def __repr__(self) -> str:
        """Friendly string representation of the class.

        :return: Uses the class name and the node we're connected to for the representation
        """
        return f"{self.__class__.__name__}: {self.__mesh_details.host}"

    def __create_session(self) -> ClientSession:
        """Initialise a session and ensure that errors are raised based on the HTTP status codes."""
        session = ClientSession(raise_for_status=True)
        return session

    def _build_mesh_entities(self, track_time, mesh_details: dict[ActionKey, Any]) -> list[DeviceEntity | NodeEntity]:
        """Build a list of mesh entities with the given information."""

        self._mark_time(track_time, ProcessTimerLabels.ENTITIES_PROCESS_START)

        # retrieve the capabilities per entity type
        capabilities_by_scope = self._split_capability_into_scopes(self._capabilities.values())
        capability_mapping_by_scope: dict[str, dict[ActionKey, MeshCapability]] = {
            "device": {cap.action_definition.key: cap for cap in capabilities_by_scope.device},
            "node": {cap.action_definition.key: cap for cap in capabilities_by_scope.node},
        }

        # helper to retrieve deta from the index
        def index_by(key: ActionKey, subkey: str | None = None, *, id_field: str = "deviceUUID"):
            data = mesh_details.get(key, {})
            items = data.get(subkey, []) if subkey else data
            if not isinstance(items, list):
                return {}
            return {i.get(id_field): i for i in items if i.get(id_field)}

        # device ID based indices
        by_id = {
            "backhaul": index_by("GET_BACKHAUL", "backhaulDevices"),
            "ethernet": index_by("GET_ETHERNET_PORT_CONNECTIONS", id_field="device_id"),
            "firmware": index_by("GET_UPDATE_FIRMWARE_STATE", "firmwareUpdateStatus"),
            "stats": index_by("GET_SYSTEM_STATS", id_field="device_id"),
            "wifi": index_by("GET_NODE_WIRELESS_CONNECTIONS", "nodeWirelessConnections", id_field="deviceID"),
        }

        # MAC based indices
        dhcp_reservations = mesh_details.get("GET_LAN_SETTINGS", {}).get("dhcpSettings", {}).get("reservations", [])
        dhcp_by_mac = {r["macAddress"].lower(): r for r in dhcp_reservations if r.get("macAddress")}

        net_conns = defaultdict(list)
        for conn in mesh_details.get("GET_NETWORK_CONNECTIONS", []):
            if mac := conn.get("macAddress"):
                net_conns[mac.lower()].append(conn)
        node_wifi_by_mac = {
            conn.get("macAddress").lower(): conn
            for node in mesh_details.get("GET_NODE_WIRELESS_CONNECTIONS", {}).get("nodeWirelessConnections", [])
            for conn in node.get("connections", [])
            if conn.get("macAddress")
        }
        pc_by_mac = {
            mac.lower(): rule
            for rule in mesh_details.get("GET_PARENTAL_CONTROL_INFO", {}).get("rules", [])
            for mac in rule.get("macAddresses", [])
        }

        # process the results
        ret = []
        results_time = self.__last_gather_details.get(ProcessTimerLabels.MESH_SCOPED_GATHER_DETAILS_START.value)
        is_dhcp_enabled: bool = mesh_details.get("GET_LAN_SETTINGS", {}).get("isDHCPEnabled", False)

        for entity in mesh_details.get("GET_DEVICES", {}).get("devices", []):
            dev_id = entity.get("deviceID")
            entity_data: dict[str, Any] = {
                EntityDataProperties.RESULTS_TIME: results_time,
                EntityDataProperties.DEVICE_DETAILS: entity,
            }

            if "nodeType" not in entity:
                # devices
                pc, dhcp, wifi, net = [], [], [], []
                for adapter in entity.get("knownInterfaces", []):
                    mac = adapter.get("macAddress", "").lower()
                    if rule := pc_by_mac.get(mac):
                        pc.append(rule)
                    if res := dhcp_by_mac.get(mac):
                        res["enabled"] = is_dhcp_enabled
                        dhcp.append(res)
                    if conn := node_wifi_by_mac.get(mac):
                        wifi.append(conn)
                    if conns := net_conns.get(mac):
                        net.extend(conns)

                entity_data.update(
                    {
                        EntityDataProperties.NODE_NETWORK_CONNECTIONS: net,
                        EntityDataProperties.PARENTAL_CONTROLS: pc,
                        EntityDataProperties.RESERVATION_DETAILS: dhcp,
                        EntityDataProperties.WIRELESS_CONNECTION_DETAILS: wifi,
                    }
                )
                ret.append(
                    DeviceEntity(
                        entity_data, capability_mapping_by_scope.get("device", {}), self._supplementary_redactions
                    )
                )

            else:
                # nodes
                node_map = {
                    EntityDataProperties.BACKHAUL: by_id["backhaul"].get(dev_id),
                    EntityDataProperties.ETHERNET_PORT_CONNECTIONS: by_id["ethernet"].get(dev_id),
                    EntityDataProperties.FIRMWARE_DETAILS: by_id["firmware"].get(dev_id),
                    EntityDataProperties.SYSTEM_STATS: by_id["stats"].get(dev_id),
                }
                if wifi_conn := by_id["wifi"].get(dev_id):
                    node_map[EntityDataProperties.WIRELESS_CONNECTION_DETAILS] = wifi_conn.get("connections", [])

                entity_data.update({k: v for k, v in node_map.items() if v})
                ret.append(
                    NodeEntity(entity_data, capability_mapping_by_scope.get("node", {}), self._supplementary_redactions)
                )

        self._mark_time(track_time, ProcessTimerLabels.ENTITIES_PROCESS_END)
        return ret

    def _build_transaction_payload(
        self, required_capabilities: Iterable[MeshCapability], action_payloads: dict[ActionKey, Any] | None = None
    ) -> tuple[list[dict[str, Any]], ...]:
        """Build the payload for a transaction based on the given information.

        Up to two payloads are returned. Later versions of firmware seem to fail a transaction if there is a mixture
        of actions that require auth and those that don't.

        :param required_capabilities: the capabailities that should be included in the transaction request.
        :param action_payloads: dictionary containing the payloads for each action. If the action does not have
        a payload specified it defaults to an empty dictionary.
        """

        if action_payloads is None:
            action_payloads = {}

        payload_auth: list[dict[str, Any]] = []
        payload_no_auth: list[dict[str, Any]] = []
        ret: list[list[dict[str, Any]]] = []

        for cap in required_capabilities:
            entry: dict[str, Any] = {
                "action": cap.action_uri,
                "request": action_payloads.get(cap.action_definition.key, cap.action_definition.payload or {}),
            }
            if cap.action_definition.requires_auth:
                payload_auth.append(entry)
            else:
                payload_no_auth.append(entry)

        if payload_auth:
            ret.append(payload_auth)
        if payload_no_auth:
            ret.append(payload_no_auth)

        return tuple(ret)

    def _find_capability(self, capability: ActionKey) -> MeshCapability | None:
        """Find a mesh capability without raising an exception.

        :param capability: The capability to look up.
        :return: The matching supported MeshCapability, or None if it is unavailable.
        """

        ret: MeshCapability | None = None
        if (capability_value := self._capabilities.get(capability)) is not None:
            ret = (
                capability_value
                if capability_value.supported is not False and capability_value.is_valid is not False
                else None
            )

        return ret

    def _get_backhaul_from_raw(self, raw_details: dict[ActionKey, Any]) -> tuple[dict[str, Any], ...]:
        """Retrieve backhaul information from the raw details.

        N.B. no sanitising has happened on the data at this point.

        :returns: Details from the `GET_BAKHAUL` response.
        """

        return tuple(raw_details.get("GET_BACKHAUL", {}).get("backhaulDevices", []))

    def _get_capability(self, capability: ActionKey) -> MeshCapability:
        """Retrieve a mesh capability.

        Raises ValueError if the requested capability is not available.

        :param capability: The capability to retrieve.
        :return: The matching MeshCapability object.
        :raises ValueError: If the capability is not available.
        """
        if (ret := self._find_capability(capability)) is None:
            raise ValueError(f"Unknown capability ({capability})")

        return ret

    def _get_node_details_from_raw(self, raw_details: dict[ActionKey, Any]) -> tuple[dict[str, Any], ...]:
        """Retrieve node information directly from the raw details.

        Important to note that no remediation has been carried out and this is just from the raw
        data so may be incomplete.  It is intended for retrieving basic node information early
        in the gathering cycle.

        :returns: Details from the `GET_DEVICES` response.
        """

        ret: list[dict[str, Any]] = []

        for device in raw_details.get("GET_DEVICES", {}).get("devices", []):
            if "nodeType" in device:
                ret.append(device)

        return tuple(ret)

    def _get_nodes_from_raw(self, raw_details: dict[ActionKey, Any]) -> list[dict[str, str]]:
        """Retrieve some basic details about the nodes from the given `GET_DEVICES` details.

        This data is matched against `GET_BACKHAUL` to provide a more accurate resultset.

        :return: information that should be enough to make simple requests to the node.
        """

        ret: list[dict[str, str]] = []
        nodes: tuple[dict[str, Any], ...] = self._get_node_details_from_raw(raw_details)
        connected_nodes_by_id: dict[str, dict[str, Any]] = {
            str(node.get("deviceID")): node for node in nodes if node.get("deviceID") and node.get("connections")
        }
        backhaul_info: tuple[dict[str, Any], ...] = self._get_backhaul_from_raw(raw_details)
        backhaul_info_by_id: dict[str, dict[str, Any]] = {
            str(bi.get("deviceUUID")): bi for bi in backhaul_info if bi.get("deviceUUID")
        }

        # secondary nodes
        ret = [
            {"id": node, "ip": str(backhaul_info_by_id.get(node, {}).get("ipAddress"))}
            for node in connected_nodes_by_id
            if backhaul_info_by_id.get(node, {}).get("ipAddress")
        ]

        # primary node
        primary_node: dict[str, Any] | None = next(
            (node for node in connected_nodes_by_id.values() if node.get("nodeType") == "Master"), None
        )
        if primary_node is not None and (primary_node_id := primary_node.get("deviceID")) is not None:
            ret.append({"id": primary_node_id, "ip": self.__mesh_details.host})

        return ret

    def _group_sort_services(self, service_list: Iterable[str]) -> dict[str, list[int]]:

        groups = defaultdict(list)
        for value in service_list:
            match = re.match(r"^(.*?)(\d*)$", value)
            if match is not None:
                prefix = match.group(1)
                number = int(match.group(2)) if match.group(2) else 1

                groups[prefix].append((number, value))

        # Sort each group by the trailing number
        for prefix in groups:
            groups[prefix].sort(key=lambda item: item[0])

        # Get the grouped strings
        grouped_values: dict[str, list[int]] = {
            prefix: [number for number, value in items] for prefix, items in groups.items()
        }

        return grouped_values

    def _mark_time(self, enabled: bool, name: ProcessTimerLabels) -> None:
        """Stamp the time into the tracking object."""

        if enabled:
            self.__last_gather_details[name.value] = time.time()

    def _remediate_mesh_entities(
        self, track_time: bool, entity_details: list[DeviceEntity | NodeEntity]
    ) -> list[DeviceEntity | NodeEntity]:
        """Apply any remediations necessary to ensure mesh entity details are as complete as possible."""

        ret: list[DeviceEntity | NodeEntity] = []

        self._mark_time(track_time, ProcessTimerLabels.REMEDIAL_WORK_START)
        for node_or_device in entity_details:
            # region #-- establish the parent/child relationship for entities
            audit_history: list[AttributeAuditEntry] = []
            # check if the parent is known in GET_DEVICES - assumes the first connection that has a parent is correct
            parent_node: str | NodeEntity | None = next(
                (
                    conn.get("parentDeviceID")
                    for conn in node_or_device.raw_details.get(EntityDataProperties.DEVICE_DETAILS, {}).get(
                        "connections", []
                    )
                ),
                None,
            )
            audit_history.append(AttributeAuditEntry(EntityDataProperties.DEVICE_DETAILS.value, parent_node))
            if isinstance(node_or_device, NodeEntity):  # node?
                # use backhaul info
                parent_ip: str | None = node_or_device.raw_details.get(EntityDataProperties.BACKHAUL, {}).get(
                    "parentIPAddress"
                )
                if parent_ip is not None:
                    parent_node = next(
                        (
                            node
                            for node in entity_details
                            if isinstance(node, NodeEntity)
                            and any(adapter.primary and adapter.ip == parent_ip for adapter in node.adapter_info.value)
                        ),
                        None,
                    )
                    if parent_node is not None:
                        audit_history.append(
                            AttributeAuditEntry(
                                EntityDataProperties.BACKHAUL.value, parent_ip, kind=AttributeAction.REPLACE
                            )
                        )
            elif isinstance(node_or_device, DeviceEntity) and node_or_device.status:
                if not parent_node:
                    # region #-- let's look in the wireless node connections for a parent --#
                    adapter_macs: set[str] = {
                        adi.mac for adi in node_or_device.adapter_info.value if adi.mac is not None
                    }
                    if adapter_macs:
                        nodes = [node for node in entity_details if isinstance(node, NodeEntity)]
                        for node in nodes:
                            if any(
                                pd.get("macAddress") in adapter_macs
                                for pd in node.raw_details.get(EntityDataProperties.WIRELESS_CONNECTION_DETAILS, {})
                            ):
                                parent_node = node.unique_id.value
                                break
                        audit_history.append(
                            AttributeAuditEntry(
                                EntityDataProperties.WIRELESS_CONNECTION_DETAILS.value,
                                parent_node,
                                kind=AttributeAction.REPLACE,
                            )
                        )
                    # endregion

                if not parent_node:
                    # region #-- still no parent so let's look in the node network connections --#
                    nnc: list[dict[str, Any]] = cast(
                        list[dict[str, Any]],
                        node_or_device.raw_details.get(EntityDataProperties.NODE_NETWORK_CONNECTIONS, []),
                    )
                    for n in nnc:
                        parent_node = n.get("parent_id")
                        if parent_node is not None:
                            audit_history.append(
                                AttributeAuditEntry(
                                    EntityDataProperties.NODE_NETWORK_CONNECTIONS.value,
                                    parent_node,
                                    kind=AttributeAction.REPLACE,
                                )
                            )
                    # endregion

            if parent_node and not isinstance(parent_node, NodeEntity):  # we have the ID so let's get the NodeEntity
                parent_node = cast(
                    NodeEntity | None, next((n for n in entity_details if n.unique_id == parent_node), None)
                )
            if isinstance(parent_node, NodeEntity):
                node_or_device._update_parent(MeshAttribute(parent_node, tuple(audit_history)))
                if isinstance(node_or_device, DeviceEntity):
                    parent_node._update_connected_devices(node_or_device)

            ret.append(node_or_device)

        self._mark_time(track_time, ProcessTimerLabels.REMEDIAL_WORK_END)

        return ret

    def _require_capability(
        self,
        capability: ActionKey,
        *,
        attribute_name: str,
    ) -> None:
        """Require a mesh capability for a public attribute.

        This helper is intended for properties whose availability depends on a
        mesh capability. It raises AttributeError using the public attribute name
        when the required capability is not available.

        :param capability: The capability required by the attribute.
        :param attribute_name: The public attribute name exposed by the property.
        :raises AttributeError: If the required capability is not available.
        """
        if self._find_capability(capability) is None:
            raise AttributeError(f"{type(self).__name__} has no attribute {attribute_name!r}")

    def _reset_capability_validity(self) -> None:
        """Allow all capabilities to be tested again after a node state change."""

        _LOGGER_VERBOSE.debug("resetting capability validation")
        for capability in self._capabilities.values():
            capability.reset_validity()

    def _split_capability_into_scopes(self, capabilities: Iterable[MeshCapability]) -> CapabilityScopedGroups:
        """Group the given capabilities into scopes."""

        device: list[MeshCapability] = []
        mesh: list[MeshCapability] = []
        node: list[MeshCapability] = []

        for cap in capabilities:
            if cap.supported is False or cap.is_valid is False:
                continue
            if ActionScope.DEVICE in cap.action_definition.scope:
                device.append(cap)
            if ActionScope.MESH in cap.action_definition.scope:
                mesh.append(cap)
            if ActionScope.NODE in cap.action_definition.scope:
                node.append(cap)

        return CapabilityScopedGroups(tuple(device), tuple(mesh), tuple(node))

    async def _async_detect_capabilities(self) -> None:
        """Attempt to detect the capabilities of the Mesh.

        This will read the services from the mesh and then build up the available capabilities.
        """
        bootstrap_capability: MeshCapability = self._get_capability("GET_DEVICE_INFO")
        device_info: JnapResponseSingle = await bootstrap_capability.async_execute()
        services: list[str] = [service for service in device_info.get("services", []) if isinstance(service, str)]

        detected: dict[ActionKey, MeshCapability] = {}
        for service_base, service_versions in self._group_sort_services(services).items():
            actions: tuple[ActionDefinition, ...] = _ACTION_BY_SERVICE.get(service_base, ())
            for action in actions:
                default_capability: MeshCapability | None = self._capabilities.get(action.key)
                implemented_versions: tuple[int, ...] = (
                    default_capability.implemented_versions if default_capability is not None else (1,)
                )
                capability = self._capabilities.get(action.key)
                if capability is None:
                    capability = MeshCapability(
                        action,
                        self.__mesh_details,
                        implemented_versions=implemented_versions,
                    )
                capability.service_versions = service_versions
                detected[action.key] = capability

        transaction = self._find_capability("TRANSACTION") or MeshCapability(Actions.TRANSACTION, self.__mesh_details)
        detected.setdefault(transaction.action_definition.key, transaction)

        self._capabilities = detected

    async def _async_gather_details(
        self, required_capabilities: Iterable[MeshCapability] | None = None
    ) -> dict[ActionKey, Any]:
        """Retrieve all the details for the specified capabilities."""

        ret_mesh_details: dict[ActionKey, Any] = {}
        previous_primary_node: NodeEntity | None = None
        track_time: bool = False
        if not required_capabilities:
            snapshot = self._last_snapshot
            if snapshot is not None:
                previous_primary_node = next(
                    (
                        node
                        for node in snapshot.nodes
                        if self._last_snapshot is not None and node.type == NodeType.PRIMARY
                    ),
                    None,
                )

            track_time = True
            required_capabilities = (
                cap
                for cap in self._capabilities.values()
                if cap.action_definition.features and ActionFeatures.MESH_DETAILS in cap.action_definition.features
            )

        cap_req = tuple(required_capabilities)
        capability_scope_groups: CapabilityScopedGroups = self._split_capability_into_scopes(cap_req)

        # region #-- gather the details for the mesh scoped capabilities --#
        mesh_details: dict[ActionKey, Any] = await self._async_gather_mesh_details(
            track_time, capability_scope_groups.mesh
        )
        ret_mesh_details.update(mesh_details)
        # endregion

        # region #-- action per node requests --#
        nodes: list[dict[str, str]] = self._get_nodes_from_raw(ret_mesh_details)
        node_details: dict[ActionKey, Any] = await self._async_gather_node_details(
            track_time, nodes, capability_scope_groups.node
        )
        ret_mesh_details.update(node_details)
        # endregion

        # refresh the wireless connections ready for the next request
        await self.async_refresh_wireless_connections()

        # region #-- check if we need to reset capability validity --#
        # this is based on either a reboot or firmware version change.
        if previous_primary_node is not None:
            current_primary_node: NodeEntity | None = next(
                (
                    device
                    for device in self._build_mesh_entities(False, ret_mesh_details)
                    if isinstance(device, NodeEntity) and device.type == NodeType.PRIMARY
                ),
                None,
            )
            if current_primary_node is not None:
                _LOGGER_VERBOSE.debug("determining if capabilities need revalidating")
                current_uptime: int = current_primary_node.uptime.value or 0
                current_firmware: str = current_primary_node.firmware.value.get("version", "")
                previous_uptime: int = previous_primary_node.uptime.value or 0
                previous_firmware: str = previous_primary_node.firmware.value.get("version", "")

                if current_uptime < previous_uptime or current_firmware != previous_firmware:
                    self._reset_capability_validity()
                else:
                    _LOGGER_VERBOSE.debug("no revalidation required")
        # endregion

        return ret_mesh_details

    async def _async_gather_mesh_details(
        self, track_time: bool, capabilities: Iterable[MeshCapability]
    ) -> dict[ActionKey, Any]:
        """Gather details from the mesh."""

        ret: dict[ActionKey, Any] = {}

        self._mark_time(track_time, ProcessTimerLabels.MESH_SCOPED_GATHER_DETAILS_START)
        _required_capabilities: list[MeshCapability] = list(capabilities)
        capabilities_by_action_uri: dict[str, MeshCapability] = {cap.action_uri: cap for cap in _required_capabilities}
        txn_payload: tuple[list[dict[str, Any]], ...] = self._build_transaction_payload(_required_capabilities)
        requests: list[Awaitable[JnapResponseTransaction]] = []

        for txn in txn_payload:
            cap: MeshCapability = self._get_capability("TRANSACTION")
            requests.append(cap.async_execute(payload=txn, capabilities_by_uri=capabilities_by_action_uri))

        try:
            responses = await asyncio.gather(*requests)
            for txn_idx, txn_response in enumerate(responses):
                for txn_payload_idx, resp in enumerate(txn_response):
                    action_uri: str = txn_payload[txn_idx][txn_payload_idx].get("action", "")
                    if cap_from_uri := capabilities_by_action_uri.get(action_uri):
                        ret.update({cap_from_uri.action_definition.key: resp})
        except MeshActionUnknown as exc:
            _LOGGER_VERBOSE.debug("retrying request")
            _required_capabilities = [cap for cap in _required_capabilities if cap.action_uri != exc.action]
            ret = await self._async_gather_mesh_details(track_time, _required_capabilities)

        self._mark_time(track_time, ProcessTimerLabels.MESH_SCOPED_GATHER_DETAILS_END)
        return ret

    async def _async_gather_node_details(
        self, track_time: bool, nodes: Iterable[dict[str, Any]], capabilities: Iterable[MeshCapability]
    ) -> dict[ActionKey, Any]:
        """Retrieve the details for node scoped requests."""

        ret: dict[ActionKey, Any] = {}

        _required_capabilities = tuple(capabilities)
        capabilities_by_action_uri: dict[str, MeshCapability] = {cap.action_uri: cap for cap in _required_capabilities}
        nodes = tuple(nodes)
        requests: list[Awaitable[JnapResponseTransaction]] = []
        txn_payload: tuple[list[dict[str, Any]], ...] = self._build_transaction_payload(_required_capabilities)

        if not _required_capabilities or not nodes or not txn_payload:
            return {}

        # build the requests that need to be made
        self._mark_time(track_time, ProcessTimerLabels.NODE_SCOPED_GATHER_DETAILS_START)
        for node in nodes:
            cap: MeshCapability = self._get_capability("TRANSACTION")
            for txn in txn_payload:
                requests.append(
                    cap.async_execute(
                        node_address=node["ip"], payload=txn, capabilities_by_uri=capabilities_by_action_uri
                    )
                )

        # make the requests
        responses = await asyncio.gather(*requests, return_exceptions=True)
        self._mark_time(track_time, ProcessTimerLabels.NODE_SCOPED_GATHER_DETAILS_END)

        # region #-- process the responses --#
        self._mark_time(track_time, ProcessTimerLabels.NODE_SCOPED_PROCESS_DETAILS_START)
        for node_index, node in enumerate(nodes):  # loop through the nodes
            # region #-- extract responses for the node --#
            start = node_index * len(txn_payload)
            node_responses = responses[start : start + len(txn_payload)]
            # endregion

            # region #-- pair the payload with node response for subsequent processing --#
            # the node response will have multiple responses in it corresponding to the actions in the payload.
            # these need combining and tagging with the node id they came from.
            for payload, transaction_responses in zip(txn_payload, node_responses, strict=True):
                if not isinstance(transaction_responses, list):
                    continue

                for request, transaction_response in zip(payload, transaction_responses, strict=True):
                    if not isinstance(transaction_response, dict):
                        continue

                    # region #-- retrieve the capability so that we can get its key --#
                    action_uri = request.get("action", "")
                    capability = capabilities_by_action_uri.get(action_uri)

                    # unlikely to have a missing capability because this should be handled by the discovery process and
                    # main gathering method however, check here in case something becomes stale or external factors change this.
                    if capability is None:
                        _LOGGER_VERBOSE.warning("unknown action URI: %s", action_uri)
                        continue
                    # endregion

                    # region #-- update the return value accordingly --#
                    if capability.action_definition.key == "GET_NETWORK_CONNECTIONS":
                        val = [
                            {
                                **connection,
                                "parent_id": node["id"],
                            }
                            for connection in transaction_response.get("connections", [])
                        ]
                        ret.setdefault(capability.action_definition.key, []).extend(val)
                    else:
                        val = {
                            **transaction_response,
                            "device_id": node["id"],
                        }
                        ret.setdefault(capability.action_definition.key, []).append(val)
                    # endregion
            # endregion
        self._mark_time(track_time, ProcessTimerLabels.NODE_SCOPED_PROCESS_DETAILS_END)
        # endregion

        return ret

    async def _async_get_speedtest_results(
        self, *, count: int | None = None, result_ids: Sequence[int] | None = None
    ) -> list[SpeedtestResult]:
        """Retrieve speedtest results from the mesh."""

        if (count is None) == (result_ids is None):
            raise ValueError("Provide exactly one of count or result_ids")

        if count is not None and count < 1:
            raise ValueError("Count must be greater than zero")

        if result_ids is not None and not result_ids:
            return []

        cap: MeshCapability = self._get_capability("GET_SPEEDTEST_RESULTS")
        payload: JnapPayloadSingle = {**cap.action_definition.payload}
        if count is not None:
            payload["lastNumberOfResults"] = count

        if result_ids is not None:
            payload["resultIDs"] = list(result_ids)

        resp: JnapResponseSingle = await cap.async_execute(payload=payload)
        raw_results = resp.get("healthCheckResults")
        if raw_results is None:
            return []

        ret: list[SpeedtestResult] = []
        for raw_result in raw_results:
            try:
                result = _process_speedtest_results(raw_result)
            except ValueError:
                pass
            else:
                ret.append(result)

        return ret

    async def _async_remediate_capabilities(self) -> None:
        """Apply remediation to invalidate capabilities that may have been reported as supported but shouldn't be."""

        # check if speedtest is actually available
        speedtest_capability: MeshCapability | None = self._find_capability("GET_SPEEDTEST_TYPES")
        if speedtest_capability is not None:
            speedtest_info: JnapResponseSingle = await speedtest_capability.async_execute()
            healthcheck_modules: set[str] = {
                module for module in speedtest_info.get("supportedHealthCheckModules", []) if isinstance(module, str)
            }
            if "SpeedTest" not in healthcheck_modules:
                for act in (
                    action
                    for action in Actions.values()
                    if action.features is not None and ActionFeatures.SPEEDTEST in action.features
                ):
                    cap = self._find_capability(act.key)
                    if cap is not None:
                        cap.mark_as_invalid()

        # disbale functionality based on being in bridge mode
        wan_capability: MeshCapability | None = self._find_capability("GET_WAN_INFO")
        if wan_capability is not None:
            wan_info: JnapResponseSingle = await wan_capability.async_execute()
            if wan_info.get("detectedWANType", "").lower() == "bridge":
                for act in (
                    action
                    for action in Actions.values()
                    if action.features is not None and ActionFeatures.PARENTAL_CONTROL in action.features
                ):
                    cap = self._find_capability(act.key)
                    if cap is not None:
                        cap.mark_as_invalid()

    async def async_authenticate_and_refresh(self, ignore_auth_boundary_check: bool = False) -> MeshSnapshot:
        """Test credentials and refresh the data.

        Probes for capabilities, attempts login and retrieves details for the discovered capabilities.

        :param ignore_auth_boundary_check: `True` to ignore the lower boundary check for auth.
        :raises MeshInvalidCredentials: The password is invalid.
        :raises MeshInvalidCredentialsNoRetry: The number of attempts is lower than the boundary for retries.
        :raises MeshInvalidCredentialsWithDelay: The mesh has informed the password is incorrect but a delay should be used before retrying.
        :raises MeshNodeNotPrimary: The specified node reports that it is not the primary node.
        """

        # check that we're pointing to the primary node
        cap = self._get_capability("GET_DEVICE_MODE")
        resp: JnapResponseSingle = await cap.async_execute()
        if resp.get("mode", "").lower() != "master":
            raise MeshNodeNotPrimary

        # detect available capabilities
        await self._async_detect_capabilities()

        # test the password
        self.__mesh_details.password = self._password
        await self.async_test_credentials(ignore_boundary_check=ignore_auth_boundary_check)

        # remediate capabilities
        await self._async_remediate_capabilities()

        # set the flag so that the refresh will work as expected
        self.__initialise_executed = True

        return await self.async_refresh()

    @needs_auth_and_refresh
    async def async_check_for_updates(self) -> None:
        """Ask the mesh to look for new versions of firmware for the nodes.

        Only a check is done.  The firmware isn't actually updated.
        """

        cap: MeshCapability = self._get_capability("UPDATE_FIRMWARE")
        payload: JnapPayloadSingle = {
            "onlyCheck": True,
        }
        await cap.async_execute(payload=payload)

    async def async_close(self) -> None:
        """Close the session to the mesh."""
        if not self.__passed_session:
            await self.__mesh_details.session.close()

    @needs_auth_and_refresh
    async def async_clear_speedtest_results(self) -> None:
        """Clear the speedtest results."""

        cap: MeshCapability = self._get_capability("CLEAR_SPEEDTEST_RESULTS")
        await cap.async_execute()

    @needs_auth_and_refresh
    async def async_get_channel_scan_info(self) -> MappingProxyType[str, Any]:
        """Get the current state of the channel scan.

        :return: dictionary containing the channel scan results
        """

        cap: MeshCapability = self._get_capability("GET_CHANNEL_SCAN_STATUS")
        ret: JnapResponseSingle = await cap.async_execute()

        return MappingProxyType(ret)

    @needs_auth_and_refresh
    async def async_get_devices(
        self,
        identity: tuple[str, ...] | None = None,
        *,
        raise_for_missing: bool = True,
    ) -> tuple[DeviceEntity, ...]:
        """Get matching devices if identity is specified, or all devices."""

        device_capabilities = {
            cap
            for cap in self._capabilities.values()
            if cap.action_definition.features and ActionFeatures.DEVICE_INFO in cap.action_definition.features
        }
        device_details = await self._async_gather_details(device_capabilities)
        entities = self._remediate_mesh_entities(False, self._build_mesh_entities(False, device_details))
        all_devices = [dev for dev in entities if isinstance(dev, DeviceEntity)]

        if identity is None:
            return tuple(sorted(all_devices, key=lambda d: str(d.name)))

        found_devices: list[DeviceEntity] = []
        found_original_identities: list[str] = []

        mac_regex = re.compile(r"^[a-f0-9]{2}((:|-)*[a-f0-9]{2}){5}$", re.IGNORECASE)

        for original_ident in identity:
            ident = original_ident.strip().lower()
            match = None

            try:
                uuid.UUID(ident)
                match = next((d for d in all_devices if str(d.unique_id).lower() == ident), None)
            except ValueError:
                if mac_regex.match(ident):
                    match = next(
                        (
                            d
                            for d in all_devices
                            if any(str(a.mac).strip().lower() == ident for a in d.adapter_info.value)
                        ),
                        None,
                    )
                else:
                    match = next((d for d in all_devices if str(d.name).strip().lower() == ident), None)

            if match:
                found_devices.append(match)
                found_original_identities.append(original_ident)

        if raise_for_missing and len(found_devices) != len(identity):
            missing = set(identity) - set(found_original_identities)
            raise MeshDeviceNotFoundResponse(found=found_devices, missing=list(missing))

        return tuple(sorted(found_devices, key=lambda d: str(d.name)))

    @needs_auth_and_refresh
    async def async_get_speedtest_result_by_id(self, result_ids: Sequence[int]) -> tuple[SpeedtestResult, ...]:
        """Retrieve speedtest results by ID.

        :param result_ids: the ids of the result objects you want to retrieve.
        :return: speedtest results detailing the requested IDs.
        """

        return tuple(await self._async_get_speedtest_results(result_ids=result_ids))

    @needs_auth_and_refresh
    async def async_get_speedtest_results(
        self,
        count: int = 10,
        *,
        only_completed: bool = False,
    ) -> tuple[SpeedtestResult, ...]:
        """Retrieve the specified number of results from mesh optionally filtering to only completed results.

        :param count: the maximum number of results to return, before filtering.
        :param only_completed: optional filter allowing you to remove results that are not completed.
        :return: the optionally filtered speedtest results.
        """

        results = await self._async_get_speedtest_results(count=count)
        if only_completed:
            results = [result for result in results if result.exit_code != SpeedtestExitCode.NOT_AVAILABLE]

        return tuple(results)

    @needs_auth_and_refresh
    async def async_get_speedtest_status(self) -> SpeedtestResult | None:
        """Return details about the current stage of a Speedtest.

        :return: Details about the current stage of the Speedtest.
        `None` is returned if the responses does not indicate a speedtest is runnig.
        """

        ret: SpeedtestResult | None = None
        cap: MeshCapability = self._get_capability("GET_SPEEDTEST_STATUS")
        result: JnapResponseSingle = await cap.async_execute()
        with contextlib.suppress(ValueError):
            ret = _process_speedtest_results(result)

        return ret

    @needs_auth_and_refresh
    async def async_get_update_state(self) -> bool:
        """Get the state of the running check for updates.

        :return: True if still running, False if not
        """

        cap: MeshCapability = self._get_capability("GET_UPDATE_FIRMWARE_STATE")
        resp: JnapResponseSingle = await cap.async_execute()
        node_results = resp.get("firmwareUpdateStatus", [])
        all_states = ["pendingOperation" in node for node in node_results]

        ret: bool = any(all_states)

        return ret

    @needs_auth_and_refresh
    async def async_get_upnp_state(self) -> MappingProxyType[str, bool]:
        """Retrieve the current state of UPnP.

        :return: dictionary containing information about the state of UPnP functionality
        """

        cap: MeshCapability = self._get_capability("GET_UPNP_SETTINGS")
        ret: JnapResponseSingle = await cap.async_execute()

        return MappingProxyType(ret)

    async def async_ping(self) -> str | None:
        """Test to see if the mesh is reachable.

        :return: `pong` if the mesh was reachable, `None` otherwise.
        """

        ret: str | None = None
        with contextlib.suppress(
            TimeoutError, asyncio.TimeoutError, aiohttp.ClientConnectionError, aiohttp.ClientConnectorError
        ):
            resp = await self.__mesh_details.session.head(
                api.jnap_url(self.__mesh_details.host),
                raise_for_status=False,
                timeout=2,  # pyright:ignore[reportArgumentType] if float is passed it's classed as total
            )

            # the mesh will respond with an invalid URL as it hasn't been formatted properly
            if resp.status == 404:
                ret = "pong"

        return ret

    @needs_auth_and_refresh
    async def async_reboot_mesh(self, wait: bool = False) -> None:
        """Reboot the mesh.

        :param wait: `True` to wait for the reboot process to complete.
        """

        snapshot = self._last_snapshot
        if snapshot is None:
            raise MeshDeviceNotFoundResponse

        found_node = None
        for node in snapshot.nodes:
            if node.type == NodeType.PRIMARY:
                found_node = node
                break

        if found_node is None:
            raise MeshDeviceNotFoundResponse

        await found_node.async_reboot(force=True, wait=wait)

    @needs_auth_and_refresh
    async def async_refresh(self) -> MeshSnapshot:
        """Refresh the details after the initial gather."""

        mesh_details: dict[ActionKey, Any] = await self._async_gather_details()
        mesh_entities: list[DeviceEntity | NodeEntity] = self._build_mesh_entities(True, mesh_details)
        mesh_entities = self._remediate_mesh_entities(True, mesh_entities)
        self._last_snapshot = MeshSnapshot(
            self._capabilities,
            mesh_details,
            tuple(mesh_entities),
            self.__last_gather_details,
            disable_redaction=self._disable_redaction,
            supplemetary_redactions=self._supplementary_redactions,
        )

        return self._last_snapshot

    @needs_auth_and_refresh
    async def async_refresh_wireless_connections(self) -> None:
        """Request a refresh of the mesh-scoped wireless connection details.

        No exceptions are raised because this should not be a destructive functin.
        """

        if (cap := self._find_capability("REFRESH_NODE_WIRELESS_CONNECTIONS")) is None:
            return

        try:
            await cap.async_execute()
        except MeshActionRateLimited as exc:
            _LOGGER_VERBOSE.debug("wireless refresh is rate limited for another %s seconds", exc.time_remaining_secs)
        except Exception as exc:  # noqa: BLE001
            _LOGGER_VERBOSE.debug("wireless connection refresh failed: %s", exc)

    @needs_auth_and_refresh
    async def async_set_dhcp_reservations(
        self, reservations: Iterable[DhcpReservation], *, replace: bool = False
    ) -> None:
        """Update the DHCP reservations used by the mesh.

        :param reservations: An iterable of DHCP reservation objects to be configured.
        :param replace: If True, the existing reservation list is entirely replaced by the new set.
            If False, new reservations are appended and existing ones are updated  based on their MAC address.
        """

        cap = self._get_capability("GET_LAN_SETTINGS")
        lan_settings = await cap.async_execute()

        reservation_list = [
            {"description": reservation.description, "ipAddress": reservation.ip, "macAddress": reservation.mac}
            for reservation in reservations
        ]

        new_lan_settings: dict[str, Any] = {
            "dhcpSettings": lan_settings["dhcpSettings"],
            "hostName": lan_settings["hostName"],
            "ipAddress": lan_settings["ipAddress"],
            "isDHCPEnabled": lan_settings["isDHCPEnabled"],
            "networkPrefixLength": lan_settings["networkPrefixLength"],
        }

        if replace:
            new_lan_settings["dhcpSettings"]["reservations"] = reservation_list
        else:
            current_reservations = new_lan_settings["dhcpSettings"].get("reservations", [])
            existing_map = {res["macAddress"]: res for res in current_reservations}

            for res in reservation_list:
                mac = res["macAddress"]
                if mac in existing_map:
                    idx = current_reservations.index(existing_map[mac])
                    current_reservations[idx] = res
                else:
                    current_reservations.append(res)

            new_lan_settings["dhcpSettings"]["reservations"] = current_reservations

        cap = self._get_capability("SET_LAN_SETTINGS")
        await cap.async_execute(payload=new_lan_settings)

    @needs_auth_and_refresh
    async def async_set_guest_wifi_state(self, state: bool) -> None:
        """Set the state of the guest Wi-Fi.

        The radios object is a required parameter for the API call but isn't handled in this method.
        Instead, a call is made to retrieve the existing settings and those are relayed back.  This assumes that
        a guest network has been created in the official UI.

        :param state: True to enable, False to disable
        """

        # get the current radio settings from the API; they may have changed
        cap: MeshCapability = self._get_capability("GET_GUEST_NETWORK_INFO")
        resp: JnapResponseSingle = await cap.async_execute()
        radios = resp.get("radios", [])

        for radio_details in radios:
            radio_details["isEnabled"] = state
            radio_details["broadcastGuestSSID"] = state

        payload = {
            "isGuestNetworkEnabled": state,
            "radios": radios,
        }
        cap = self._get_capability("SET_GUEST_NETWORK")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_homekit_state(self, state: bool) -> None:
        """Set the state of the HomeKit feature.

        :param state: True to enable, False to disable
        """

        cap: MeshCapability = self._get_capability("SET_HOMEKIT_SETTINGS")
        await cap.async_execute(payload={"isEnabled": state})

    @needs_auth_and_refresh
    async def async_set_mac_filter_addresses(self, addresses: Iterable[str], replace: bool = False) -> None:
        """Set the MAC addresses that should be filtered using the current mode.

        :param addresses: an iterable of MAC addresses to filter.
        :param replace: True to replace the current list, False (default) to append the addresses
            to the filtered list.
        :raises ValueError: when no addresses have been provided for filtering.
        """

        await self.async_set_mac_filter_mode_and_settings(addresses=addresses, replace=replace)

    @needs_auth_and_refresh
    async def async_set_mac_filter_mode(self, mode: MacFilteringMode) -> None:
        """Set the mode to be used for MAC filtering.

        :param mode: Mode that should be used.
        """

        await self.async_set_mac_filter_mode_and_settings(mode=mode)

    @overload
    async def async_set_mac_filter_mode_and_settings(
        self, *, mode: MacFilteringMode | None, addresses: None = None, replace: bool = False
    ) -> None: ...

    @overload
    async def async_set_mac_filter_mode_and_settings(
        self, *, mode: MacFilteringMode | None = None, addresses: Iterable[str], replace: bool
    ) -> None: ...

    @overload
    async def async_set_mac_filter_mode_and_settings(
        self, *, mode: MacFilteringMode | None, addresses: Iterable[str], replace: bool
    ) -> None: ...

    @needs_auth_and_refresh
    async def async_set_mac_filter_mode_and_settings(
        self, *, mode: MacFilteringMode | None = None, addresses: Iterable[str] | None = None, replace: bool = False
    ) -> None:
        """Update the MAC filtering settings for the mesh based on the information provided.

        :param mode: Mode that should be used.
        :param addresses: an iterable of MAC addresses to filter.
        :param replace: True to replace the current list, False (default) to append the addresses
          to the filtered list.
        :raises ValueError: when no addresses have been provided for filtering or there are too many
          addresses specified.
        """

        cap = self._get_capability("GET_MAC_FILTERING_SETTINGS")
        mac_filtering_settings = await cap.async_execute()
        max_addresses: int | None = mac_filtering_settings.pop("maxMACAddresses", None)

        if addresses is not None:
            address_list = list(addresses)
            if not address_list:
                raise ValueError("No addresses to apply to filtering.")

            if replace:
                mac_filtering_settings["macAddresses"] = address_list
            else:
                current_addresses = mac_filtering_settings.get("macAddresses", [])
                combined_addresses = set(current_addresses).union(address_list)
                mac_filtering_settings["macAddresses"] = list(combined_addresses)

            if max_addresses and len(address_list) > max_addresses:
                raise ValueError(f"The number of addresses is greater than the allowed {max_addresses}")

        if mode:
            mac_filtering_settings["macFilterMode"] = mode.value

        if addresses is not None or mode is not None:
            cap = self._get_capability("SET_MAC_FILTERING_SETTINGS")
            await cap.async_execute(payload=mac_filtering_settings)

    @needs_auth_and_refresh
    async def async_set_night_mode_state(self, state: NightModeState) -> None:
        """Set the state of the the night mode functionality.

        :param state: the state that night mode should be set to
        """

        payload: JnapPayloadSingle = {
            "Enabled": state != NightModeState.OFF,
        }
        if state != NightModeState.OFF:
            if state == NightModeState.ALWAYS:
                payload["StartingTime"] = 0
                payload["EndingTime"] = 24
            elif state == NightModeState.NIGHT_MODE:
                payload["StartingTime"] = 20
                payload["EndingTime"] = 8

        cap: MeshCapability = self._get_capability("SET_LED_NIGHT_MODE")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_parental_control_state(self, state: bool) -> None:
        """Set the state of the Parental Control feature. Rules are left intact.

        :param state: True to enabled, False to disable
        """
        # get the current rules from the API because they may be different
        cap: MeshCapability = self._get_capability("GET_PARENTAL_CONTROL_INFO")
        resp: JnapResponseSingle = await cap.async_execute()
        rules = resp.get("rules", [])

        payload = {
            "isParentalControlEnabled": state,
            "rules": rules,
        }
        cap = self._get_capability("SET_PARENTAL_CONTROL_INFO")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_scheduled_reboot_interval(self, interval: ScheduledRebootInterval) -> None:
        """Set the reboot interval for the Scheduled Reboot feature and enable it.

        :param interval: a valid interval value
        """

        payload: JnapPayloadSingle = {
            "isScheduledRebootEnabled": True,
            "rebootInterval": interval.value,
        }
        cap: MeshCapability = self._get_capability("SET_SCHEDULED_REBOOT_SETTINGS")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_scheduled_reboot_state(self, state: bool) -> None:
        """Set the state of the Scheduled Reboot feature. Interval is left intact.

        :param state: True to enabled, False to disable
        """

        # get the current interval from the API because they may be different
        cap: MeshCapability = self._get_capability("GET_SCHEDULED_REBOOT_SETTINGS")
        resp: JnapResponseSingle = await cap.async_execute()

        interval: str | None = resp.get("rebootInterval")

        if interval is None:
            raise MeshException("Interval setting not found")

        payload = {
            "isScheduledRebootEnabled": state,
            "rebootInterval": interval,
        }

        cap = self._get_capability("SET_SCHEDULED_REBOOT_SETTINGS")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_upnp_settings(
        self, enabled: bool, allow_change_settings: bool, allow_disable_internet: bool
    ) -> None:
        """Set the UPnP settings.

        :param enabled: True to enable UPnP, False to disable.
        :param allow_change_settings: Whether users can change settings when UPnP is enabled.
        :param allow_disable_internet: Whether users can disable the Internet when UPnP is enabled.
        """

        payload: JnapPayloadSingle = {
            "isUPnPEnabled": enabled,
            "canUsersConfigure": allow_change_settings,
            "canUsersDisableWANAccess": allow_disable_internet,
        }
        cap: MeshCapability = self._get_capability("SET_UPNP_SETTINGS")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_set_wps_state(self, state: bool) -> None:
        """Set the state of the WPS feature.

        :param state: True to enable, False to disable
        """

        payload: JnapPayloadSingle = {"enabled": state}
        cap: MeshCapability = self._get_capability("SET_WPS_SERVER_SETTINGS")
        await cap.async_execute(payload=payload)

    @needs_auth_and_refresh
    async def async_start_channel_scan(self) -> None:
        """Start a channel scan on the mesh."""

        try:
            cap: MeshCapability = self._get_capability("START_CHANNEL_SCAN")
            await cap.async_execute()
        except MeshAlreadyInProgress as err:
            _LOGGER.debug("%s", err)

    @overload
    async def async_start_speedtest(
        self,
        *,
        wait: Literal[False] = False,
        callback_func: SpeedtestStateCallback | None = None,
    ) -> int: ...

    @overload
    async def async_start_speedtest(
        self,
        *,
        wait: Literal[True],
        callback_func: SpeedtestStateCallback | None = None,
    ) -> SpeedtestResult: ...

    @needs_auth_and_refresh
    async def async_start_speedtest(
        self,
        *,
        wait: bool = False,
        callback_func: SpeedtestStateCallback | None = None,
    ) -> int | SpeedtestResult:
        """Start a Speedtest.

        A Speedtest is a long-running task. By default, this method returns after
        requesting the Speedtest. Set `wait` to true to poll until the Speedtest
        has completed.

        :param wait: Whether to wait for the Speedtest to complete before returning.
        :param callback_func: An optional synchronous or asynchronous callback invoked with each updated `SpeedtestResult` while waiting.
        The callback is not invoked when `wait` is false.
        :raises MeshInvalidOutput: if an invalid result is found.
        """

        # region #-- start the speedtest --#
        cap: MeshCapability = self._get_capability("START_SPEEDTEST")
        payload: JnapPayloadSingle = {
            "runHealthCheckModule": "SpeedTest",
        }
        resp: JnapResponseSingle = await cap.async_execute(payload=payload)
        result_id: int | None = resp.get("resultID")
        if result_id is None:
            raise MeshInvalidOutput("No result ID returned")
        # endregion

        if not wait:
            return result_id

        # region #-- wait and send progress if needed --#
        async for state in poll_with_yield(
            self.async_get_speedtest_status,
            interval=0.25,
            timeout=300.0,
        ):
            if state is None:
                break

            # the state isn't for the same speedtest
            if int(state.result_id) != result_id:
                break

            # process the callback
            if callback_func is not None:
                callback_result = callback_func(state)

                if inspect.isawaitable(callback_result):
                    await callback_result

            # must be finished
            if state.exit_code != SpeedtestExitCode.NOT_AVAILABLE:
                break
        # endregion

        # region #-- --#
        final_res: tuple[SpeedtestResult, ...] = await self.async_get_speedtest_result_by_id([result_id])
        if final_res:
            ret = final_res[0]
        # endregion

        return ret

    async def async_test_credentials(self, *, ignore_boundary_check: bool = False) -> bool:
        """Check the provided credentials are valid.

        :param ignore_boundary_check: `True` to ignore checking the lower boundary for which auth attempts are made.
        :return: `True` if valid
        :raises MeshActionVersionNotImplemented: If the specified version is not implemented
        :raises MeshInvalidCredentials: If the password is invalid
        :raises MeshInvalidCredentialsNoRetry: If the number of attempts is lower than the boundary for retries
        :raises MeshInvalidCredentialsWithDelay: If the mesh has informed the password is incorrect but
        a delay should be used before retrying.
        """

        ret: bool = False
        payload: JnapPayloadSingle = {}
        _LOGGER_VERBOSE.debug("ignore_boundary_check: %s", ignore_boundary_check)
        if not ignore_boundary_check:
            try:
                cap = self._get_capability("GET_PASSWORD_AUTH_STATUS")
                resp = await cap.async_execute()
                if (attempts := resp.get("attemptsRemaining")) is not None and attempts > 0 and attempts <= 2:
                    raise MeshInvalidCredentialsNoRetry(
                        details={
                            "attempts_remaining": attempts,
                            "delay_time_remaining_secs": resp.get("delayTimeRemaining"),
                        }
                    )
            except ValueError:
                pass

        cap = self._get_capability("CHECK_PASSWORD")
        if cap.action_version not in cap.implemented_versions:
            raise MeshActionVersionNotImplemented(
                f"{cap.action_definition.key} version {cap.action_version} has not been implemented"
            )

        if cap.action_version in (2, 3):
            payload = {"adminPassword": self._password}
        await cap.async_execute(payload=payload)
        ret = True

        return ret

    @property
    def connected_node(self) -> str:
        """Get the node in the mesh that we are connected to.

        :return: A string containing the node IP address
        """
        return self.__mesh_details.host

    @property
    def latest_snapshot(self) -> MeshSnapshot | None:
        """Return the latest snapshot information.

        This is a convienience property because the data is also returned by the 2 methods
        that can be used to retrieve data.

        :return: `MeshSnapshot` object.
        """

        return self._last_snapshot

    @property
    def timeout(self) -> float:
        """Get the timeout for API requests.

        :return: the current timeout applied to requests
        """

        return self.__mesh_details.request_timeout

    @timeout.setter
    def timeout(self, value: float) -> None:
        """Set the timeout for API requests.

        :param value: value to set for the timeout
        """

        self.__mesh_details.request_timeout = value
