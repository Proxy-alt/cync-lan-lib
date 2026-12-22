from __future__ import annotations

import asyncio
import datetime
import logging
import os
import time
import uuid
from enum import StrEnum
from typing import TYPE_CHECKING, Coroutine, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, computed_field
from pydantic.dataclasses import dataclass

from cync_lan.const import CYNC_LOG_NAME, YES_ANSWER

if TYPE_CHECKING:
    # uvloop is only ever referenced here for a type hint (GlobalObject.loop
    # below) - nothing in this module actually constructs a uvloop.Loop
    # itself (that only happens in main.py's standalone entry point, never
    # reached from the HA custom_component's code path). Confined to
    # TYPE_CHECKING so a real uvloop install isn't a hard runtime
    # requirement - it currently has no PyPI wheels at all for newer CPython
    # versions (e.g. 3.14), which broke installs before this change.
    import uvloop

    from cync_lan.cloud_api import CyncCloudAPI
    from cync_lan.server import nCyncServer

from cync_lan.protocols import MqttSink, StoppableService

logger = logging.getLogger(CYNC_LOG_NAME)


def _env_int(name: str, default: int) -> int:
    """An int from the environment, falling back rather than raising.

    A typo in one of these used to be able to take the whole server down at
    import; const.py guards each one individually for the same reason.
    """
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


class GlobalObjEnv(BaseModel):
    """
    Environment variables for the global object.
    This is used to store environment variables that are used throughout the application.
    """

    account_username: Optional[str] = None
    account_password: Optional[str] = None
    mqtt_host: Optional[str] = None
    mqtt_port: Optional[int] = None
    mqtt_user: Optional[str] = None
    mqtt_pass: Optional[str] = None
    mqtt_topic: Optional[str] = None
    mqtt_hass_topic: Optional[str] = None
    mqtt_hass_status_topic: Optional[str] = None
    mqtt_hass_birth_msg: Optional[str] = None
    mqtt_hass_will_msg: Optional[str] = None
    cync_srv_host: Optional[str] = None
    cync_export_host: Optional[str] = None
    enable_export_server: Optional[bool] = None
    cync_srv_ssl_cert: Optional[str] = None
    cync_srv_ssl_key: Optional[str] = None
    appended_config_dir: Optional[str] = None
    base_dir: Optional[str] = None
    app_mitm_logging: bool = False
    # Server settings that reload_env() did not carry, so the only way to
    # reach them was to set the environment before anything imported
    # cync_lan.const - which is a sequencing requirement the Home Assistant
    # integration meets deliberately, with a comment explaining why, and
    # which nothing enforces.
    cync_srv_port: Optional[int] = None
    max_tcp_conn: Optional[int] = None
    mesh_refresh_secs: int = 90
    tcp_whitelist: Optional[list] = None
    cmd_broadcasts: Optional[int] = None


class GlobalObject:
    # Addon-only attributes (e.g. `cync_lan` - the standalone CLI entry
    # point's own instance) are intentionally not declared here: core
    # cannot import their concrete types without creating a circular
    # dependency (the addon package depends on core, not the other way
    # around). Plain Python classes don't enforce annotated attributes at
    # runtime, so addon code assigning e.g. `g.cync_lan = CyncLAN()` still
    # works fine without a class-level declaration here.
    ncync_server: Optional["nCyncServer"] = None
    # mqtt_client/export_server are duck-typed by whatever the consuming
    # package provides (the real MQTTClient/ExportServer in the addon
    # package, or custom_components/cync_lan/bridge.py's CyncLanBridge in
    # the HA integration) - see cync_lan/protocols.py for the exact method
    # surface this module and utils.py actually call.
    mqtt_client: Optional["MqttSink"] = None
    loop: Union[uvloop.Loop, asyncio.AbstractEventLoop, None] = None
    export_server: Optional["StoppableService"] = None
    cloud_api: Optional["CyncCloudAPI"] = None
    tasks: List[Optional[asyncio.Task]]
    env: GlobalObjEnv = GlobalObjEnv()
    uuid: Optional[uuid.UUID] = None
    _last_valid_state_ts: float = 0.0

    _instance: Optional["GlobalObject"] = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance.tasks = []
        return cls._instance

    @property
    def last_valid_state_ts(self):
        return self._last_valid_state_ts

    @last_valid_state_ts.setter
    def last_valid_state_ts(self, value):
        self._last_valid_state_ts = value
        # TODO: send MQTT data, this can be used to trigger a restart
        # if self.mqtt_client:
        #     asyncio.create_task(self.mqtt_client.publish, "")

    def reload_env(self):
        """Re-read the environment into `self.env`.

        It used to also assign to a list of module-level names via `global`.
        Those names are not imported into this module, so the statements
        created new globals here that nothing ever read - and, crucially, did
        not update `cync_lan.const`, which is where every consumer actually
        imports from. Anything that had already done
        `from cync_lan.const import X` held its own binding regardless.

        So the rebinding was not merely redundant, it was the appearance of a
        mechanism that did not exist. `self.env` is the part that works,
        because it is read through an object at the point of use, and it is
        now the only part.
        """
        self.env.base_dir = os.environ.get("CYNC_BASE_DIR", "/root/cync-lan")
        self.env.account_username = os.environ.get("CYNC_ACCOUNT_USERNAME", None)
        self.env.account_password = os.environ.get("CYNC_ACCOUNT_PASSWORD", None)
        self.env.mqtt_host = os.environ.get("CYNC_MQTT_HOST", "homeassistant.local")
        self.env.mqtt_port = int(os.environ.get("CYNC_MQTT_PORT", 1883))
        self.env.mqtt_user = os.environ.get("CYNC_MQTT_USER")
        self.env.mqtt_pass = os.environ.get("CYNC_MQTT_PASS")
        self.env.mqtt_topic = os.environ.get("CYNC_TOPIC", "cync_lan")
        self.env.mqtt_hass_topic = os.environ.get("CYNC_HASS_TOPIC", "homeassistant")
        self.env.mqtt_hass_status_topic = os.environ.get(
            "CYNC_HASS_STATUS_TOPIC", "status"
        )
        self.env.mqtt_hass_birth_msg = os.environ.get("CYNC_HASS_BIRTH_MSG", "online")
        self.env.mqtt_hass_will_msg = os.environ.get("CYNC_HASS_WILL_MSG", "offline")
        self.env.cync_srv_host = os.environ.get("CYNC_SRV_HOST", "0.0.0.0")
        self.env.cync_export_host = os.environ.get(
            "CYNC_EXPORT_HOST", self.env.cync_srv_host
        )
        self.env.enable_export_server = (
            os.environ.get("CYNC_ENABLE_EXPORT", "0").casefold() in YES_ANSWER
        )
        self.env.cync_srv_ssl_cert = os.environ.get(
            "CYNC_DEVICE_CERT", f"{self.env.base_dir}/certs/cert.pem"
        )
        self.env.cync_srv_ssl_key = os.environ.get(
            "CYNC_DEVICE_KEY", f"{self.env.base_dir}/certs/key.pem"
        )
        self.env.appended_config_dir = os.environ.get("CYNC_CONFIG_DIR", "/config")
        self.env.app_mitm_logging = (
            os.environ.get("CYNC_APP_MITM_LOGGING", "0").casefold() in YES_ANSWER
        )
        # The server settings, read here rather than frozen at import. Each
        # keeps the same default const.py has always used, so a consumer that
        # sets nothing is unaffected.
        self.env.cync_srv_port = _env_int("CYNC_PORT", 23779)
        self.env.max_tcp_conn = _env_int("CYNC_MAX_TCP_CONN", 8)
        self.env.cmd_broadcasts = _env_int("CYNC_CMD_BROADCASTS", 2)
        # How often to ask each bridge for mesh info again, in seconds. 0 = only
        # on connect. Unset, empty or unreadable means the default.
        self.env.mesh_refresh_secs = _env_int("CYNC_MESH_REFRESH_SECS", 90)
        whitelist = os.environ.get("CYNC_TCP_WHITELIST")
        self.env.tcp_whitelist = (
            [x.strip() for x in whitelist.split(",") if x.strip()]
            if whitelist
            else None
        )


@dataclass(config=ConfigDict(arbitrary_types_allowed=True))
class Tasks:
    receive: Optional[asyncio.Task] = None
    send: Optional[asyncio.Task] = None
    callback_cleanup: Optional[asyncio.Task] = None
    proxy_task: Optional[asyncio.Task] = None
    dev_conn_watcher: Optional[asyncio.Task] = None
    proxy_conn_watcher: Optional[asyncio.Task] = None
    mesh_refresh: Optional[asyncio.Task] = None

    def __iter__(self):
        tasks = [
            self.receive,
            self.send,
            self.callback_cleanup,
            self.dev_conn_watcher,
            self.mesh_refresh,
        ]
        for task in tasks:
            if task is not None:
                yield task

    def __len__(self):
        tasks = [
            self.receive,
            self.send,
            self.callback_cleanup,
            self.dev_conn_watcher,
            self.mesh_refresh,
        ]
        # remove any that are None
        tasks = [task for task in tasks if task is not None]
        return len(list(tasks))

    async def cancel_all(self):
        """Cancels all active tasks and waits for them to finish."""
        active_tasks = list(self)
        if not active_tasks:
            return
        for task in active_tasks:
            task.cancel()
        await asyncio.gather(*active_tasks, return_exceptions=True)
        self.receive = None
        self.send = None
        self.callback_cleanup = None
        self.dev_conn_watcher = None
        self.mesh_refresh = None


class ControlMessageCallback:
    id: int
    message: Union[None, str, bytes, List[int]] = None
    sent_at: Optional[float] = None
    callback: Optional[Union[asyncio.Task, Coroutine]] = None

    def __init__(
        self,
        msg_id: int,
        message: Union[None, str, bytes, List[int]],
        sent_at: float,
        callback: Union[asyncio.Task, Coroutine],
    ):
        self.id = msg_id
        self.message = message
        self.sent_at = sent_at
        self.callback = callback
        self.lp = f"CtrlMessageCallback:{self.id}:"

    @property
    def elapsed(self) -> float:
        return time.time() - self.sent_at

    def __str__(self):
        return f"CtrlMessageCallback ID: {self.id} elapsed: {self.elapsed:.5f}s"

    def __repr__(self):
        return self.__str__()

    def __eq__(self, other: int):
        return self.id == other

    def __hash__(self):
        return hash(self.id)

    def __call__(self):
        if self.callback:
            return self.callback
        else:
            logger.debug(f"{self.lp} No callback set, skipping...")
            return None


class MessageCache:
    control: Dict[int, ControlMessageCallback]

    def __init__(self):
        self.control = dict()


@dataclass
class CacheData:
    """Cache to store data between binary packets"""

    all_data: bytes = b""
    timestamp: float = 0
    data: bytes = b""
    data_len: int = 0
    needed_len: int = 0


class RawTokenStruct(BaseModel):
    """
    Model for cloud token data.
    """

    access_token: str
    user_id: Union[str, int]
    expire_in: Union[str, int]
    refresh_token: str
    authorize: str


class ComputedTokenStruct(RawTokenStruct):
    issued_at: datetime.datetime

    @computed_field
    @property
    def expires_at(self) -> Optional[datetime.datetime]:
        """
        Calculate the expiration time of the token based on the issued_at time and expires_in.
        Returns:
            datetime.datetime: The expiration time in UTC.
        """
        if self.issued_at and self.expire_in:
            return self.issued_at + datetime.timedelta(seconds=self.expire_in)
        return None


class FanSpeed(StrEnum):
    OFF = "off"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    MAX = "max"

    def to_perc(self) -> int:
        """Convert a preset string into a percent expressed as an integer"""
        if self.value == "off":
            return 0
        elif self.value == "low":
            return 25
        elif self.value == "medium":
            return 50
        elif self.value == "high":
            return 75
        else:
            return 100


class EntityState(BaseModel):
    """
    Holds the individual state for a specific entity (outlet, bulb, etc.).
    entity is the logical device. Node is the physical device (TCP/BTLE conn).

    Args:
        name (str): The name of the entity.
        dev_id (int): The node ID of the entity.
        sub_id (int, optional): The sub ID of the entity. Defaults to 0.
        power (int, optional): The power state of the entity. Defaults to 0.
        brightness (int, optional): The brightness state of the entity. Defaults to 0.
        temperature (int, optional): the temperature state of the entity. Defaults to 0.
        red (int, optional): the red state of the entity. Defaults to 0.
        green (int, optional): the green state of the entity. Defaults to 0.
        blue (int, optional): the blue state of the entity. Defaults to 0.
        recently_seen (int, optional): has reported its state to BTLE mesh lately. Defaults to 1.
    """

    name: str = None
    dev_id: int
    # sub_id of the node_id
    sub_id: int = 0
    power: int = 0
    brightness: int = 0
    temperature: int = 0
    red: int = 0
    green: int = 0
    blue: int = 0
    recently_seen: int = 1

    def __str__(self):
        return (
            f"{self.name} ({self.dev_id}{'/{}'.format(self.sub_id) if self.sub_id > 0 else ''}): pow={self.power} bri={self.brightness} temp={self.temperature} ["
            f"r={self.red} g={self.green} b={self.blue}] recently seen: {self.recently_seen}"
        )

    def __repr__(self):
        return self.__str__()


class ConnectionType(StrEnum):
    device: str = "device"
    proxy: str = "proxy"
    app: str = "app"
