import asyncio
import contextlib
import datetime
import logging
import logging.handlers
import os
import random
import secrets
import ssl
import struct
import sys
import time
from functools import partial
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Union

from cync_lan import classify
from cync_lan.const import (
    CYNC_CLOUD_IP,
    CYNC_CLOUD_PASSTHROUGH,
    CYNC_CLOUD_PORT,
    CYNC_CMD_BROADCASTS,
    CYNC_EXPERIMENTAL_LOG_PATH,
    CYNC_HUB_ENVELOPE,
    CYNC_LOG_NAME,
    CYNC_MAX_TCP_CONN,
    CYNC_MITM_APP_LOGGER,
    CYNC_MITM_DEV_LOGGER,
    CYNC_MITM_LOG_DIR,
    CYNC_RAW,
    CYNC_TCP_WHITELIST,
    CYNC_UNSUPPORTED_LOG_PATH,
    CYNC_UNSUPPORTED_RAW_DEBUG,
    DATA_BOUNDARY,
    FACTORY_EFFECTS_BYTES,
    LIGHT_RUN_MODE_EFFECTS,
    STREAM_CHUNK_SIZE,
    TCP_BLACKHOLE_DELAY,
)
from cync_lan.logfiles import make_capture_handler, prune_old_logs
from cync_lan.metadata.model_info import (
    MULTI_ENDPOINT_TYPES,
    DeviceClassification,
    DeviceTypeInfo,
    device_type_map,
)
from cync_lan.packet import PacketBuilder
from cync_lan.structs import (
    CacheData,
    ConnectionType,
    ControlMessageCallback,
    EntityState,
    FanSpeed,
    GlobalObject,
    MessageCache,
    Tasks,
)
from cync_lan.utils import bytes2list, extract_firmware_dynamically, format_socat_style

__all__ = [
    "CyncDevice",
    "CyncTCPSession",
    "broadcast_control_command",
    "execute_scene",
    "set_group_power",
    "identify_raw_device",
    "delete_scene",
    "delete_schedule",
    "toggle_automation",
    "create_scene",
    "DIMMER_LED_BRIEFLY_DISPLAY",
    "DIMMER_LED_ALWAYS_ON",
    "set_time",
    "delete_automation",
    "delete_group",
    "query_hub_info",
    "query_device_time",
    "query_sol_config",
    "query_hub_mesh_credentials",
    "create_schedule",
    "add_automation",
    "try_resolve_telink_notification",
    "try_resolve_xlink_notification",
]
logger = logging.getLogger(CYNC_LOG_NAME)
g = GlobalObject()

# DimmingLedsIndicatorMode.java - the only two values that exist; there is no
# "off", so the level bar cannot be disabled, only made momentary.
DIMMER_LED_BRIEFLY_DISPLAY = 1
DIMMER_LED_ALWAYS_ON = 2
# SetDimmingLedsIndicatorBrightnessCommand.java's Action subclasses. Only
# Preview carries a level; Save and ExitPreview are bare.
DIMMER_LED_ACTION_PREVIEW = 1
DIMMER_LED_ACTION_SAVE = 2
DIMMER_LED_ACTION_EXIT_PREVIEW = 3

_unsupported_logger: Optional[logging.Logger] = None
_experimental_logger: Optional[logging.Logger] = None

# ============================================================================
# ORIENTATION - this file has two halves:
#
#   class CyncDevice      - in-memory model of one physical device
#                           (light/switch/plug/fan/sensor/hvac): capability
#                           classification, cached state, outbound commands.
#   class CyncTCPSession  - one TCP connection (device or Cync app): reader/
#                           writer lifecycle, MITM cloud proxying, and the
#                           inbound packet parser.
#
# Inbound packet path, in call order:
#   parse_raw_data -> parse_packet -> _dispatch_device_request
#                  -> _handle_43_packet / _handle_83_packet
#                  -> _handle_73_mesh_control -> _process_73_mesh_info
#
# There used to be a hand-maintained index of line numbers here. Every entry
# had drifted 650-1200 lines out of date, which is worse than no index at
# all - grep for the name instead; the structure above is what stays true.
# ============================================================================


def _get_unsupported_logger() -> logging.Logger:
    """Lazily set up the dedicated, always-separate log file for unsupported/unknown
    device captures (see CYNC_UNSUPPORTED_RAW_DEBUG). Mirrors the per-connection MITM
    logger setup, but as a single shared logger so all sightings land in one file."""
    global _unsupported_logger
    if _unsupported_logger is not None:
        return _unsupported_logger
    ulogger = logging.getLogger("cync_lan.unsupported")
    ulogger.setLevel(logging.DEBUG)
    ulogger.propagate = False
    log_path = Path(CYNC_UNSUPPORTED_LOG_PATH)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s.%(msecs)03d %(message)s", datefmt="%Y/%m/%d %H:%M:%S"
    )
    file_handler = make_capture_handler(log_path)
    file_handler.setFormatter(formatter)
    ulogger.addHandler(file_handler)
    _unsupported_logger = ulogger
    return ulogger


def _get_experimental_logger() -> logging.Logger:
    """Lazily set up the dedicated, always-on log file for experimental_*
    command/service invocations (see CYNC_EXPERIMENTAL_LOG_PATH). Unlike
    _get_unsupported_logger()'s capture (opt-in via
    CYNC_UNSUPPORTED_RAW_DEBUG), this one is never gated behind a feature
    flag - every experimental command records itself here the moment it
    runs, so the file is always ready to attach to a bug report without
    the user needing to have pre-enabled anything. See
    _warn_experimental_cmd_code/_warn_experimental_group_targeting/
    _warn_experimental_transport_unconfirmed, which write to this on
    every call (not just once-per-process like their console warning).

    Since this runs on every experimental command with no opt-in flag,
    it must never be able to block/break the actual command being sent -
    if CYNC_EXPERIMENTAL_LOG_PATH's directory can't be created (bad
    permissions, read-only filesystem, etc.), this logs one error to the
    main logger and falls back to a no-op logger (NullHandler) instead of
    raising, rather than taking down whatever command triggered it."""
    global _experimental_logger
    if _experimental_logger is not None:
        return _experimental_logger
    elogger = logging.getLogger("cync_lan.experimental")
    elogger.setLevel(logging.DEBUG)
    elogger.propagate = False
    try:
        log_path = Path(CYNC_EXPERIMENTAL_LOG_PATH)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        formatter = logging.Formatter(
            "%(asctime)s.%(msecs)03d %(message)s", datefmt="%Y/%m/%d %H:%M:%S"
        )
        file_handler = make_capture_handler(log_path)
        file_handler.setFormatter(formatter)
        elogger.addHandler(file_handler)
    except OSError as e:
        logger.error(
            f"Could not set up the experimental-features log file at "
            f"{CYNC_EXPERIMENTAL_LOG_PATH}: {e}. Experimental command usage will "
            f"only appear in the main log from now on."
        )
        elogger.addHandler(logging.NullHandler())
    _experimental_logger = elogger
    return elogger


def capture_unsupported_device(
    ip_lp: str,
    dev_id: int,
    from_pkt: str,
    ctrl_bytes: Optional[bytes],
    raw: bytes,
):
    """Write one sighting of an unrecognized/unsupported device to the dedicated
    unsupported-devices log, tagged with whatever identity info is available.
    No-op unless CYNC_UNSUPPORTED_RAW_DEBUG is set - independent of CYNC_RAW_DEBUG,
    so this can be left running for an extended capture without full raw-debug noise.

    Filters:
      - Feature flag off                       → no-op
      - Known + supported device               → no-op (nothing unusual)
      - dev_id == 0 (mesh broadcast pseudo-ID) → no-op (protocol artifact, not a device)

    About dev_id == 0
    -----------------
    In the Cync BTLE mesh protocol, valid addressable device IDs occupy the
    1–255 range.  ID 0 is reserved as a broadcast / group pseudo-address used
    by the mesh network itself.  Every bridge re-broadcasts a status update for
    dev_id=0 on every state-change cycle (fa db 13 packets with the group's
    aggregate power state).  These are expected, benign, and appear in very high
    volume — logging them would drown the unsupported-devices file with hundreds
    of false-positives per minute.
    """
    if not CYNC_UNSUPPORTED_RAW_DEBUG:
        return
    if dev_id == 0:
        return  # mesh broadcast/group pseudo-ID, not an actual device
    node_repr = g.ncync_server.node_devices.get(dev_id)
    if node_repr is not None:
        if node_repr.metadata is not None and node_repr.metadata.supported:
            return  # a real, supported device - nothing unusual to capture
        name = node_repr.name
        dev_type = node_repr.type
    else:
        name = "(not in local config)"
        dev_type = "?"
    ctrl_str = ctrl_bytes.hex(" ") if ctrl_bytes else "n/a"
    _get_unsupported_logger().debug(
        f"{ip_lp} dev_id={dev_id} name='{name}' type={dev_type} from_pkt={from_pkt} "
        f"ctrl_bytes={ctrl_str}\nHEX: {raw.hex(' ')}\nINT: {list(raw)}"
    )


def capture_unknown_packet(ip_lp: str, reason: str, raw: bytes):
    """Write a genuinely unrecognized packet to the dedicated unsupported-devices log
    - one that doesn't even parse far enough to have a dev_id (an unrecognized
    top-level header byte, or unrecognized ctrl_bytes on a 0x83/0x73 packet). This is
    the more important case for something like a standalone sensor that might not use
    any packet shape cync-lan already knows about at all. See capture_unsupported_device
    for the dev_id-based case. No-op unless CYNC_UNSUPPORTED_RAW_DEBUG is set.
    """
    if not CYNC_UNSUPPORTED_RAW_DEBUG:
        return
    _get_unsupported_logger().debug(
        f"{ip_lp} UNKNOWN ({reason})\nHEX: {raw.hex(' ')}\nINT: {list(raw)}"
    )


_EXPERIMENTAL_CMDS_WARNED: set = set()


def _log_experimental(lp: str, name: str, reason: str) -> None:
    """Writes one line to the dedicated experimental-features log file
    (CYNC_EXPERIMENTAL_LOG_PATH) EVERY time an experimental command runs -
    unlike the console warnings below, which only fire once per process
    per command name. Pull this file (not the main log) when reporting a
    bug about any experimental_* command/service: it's a focused record
    of exactly which experimental functionality ran, when, and why it's
    experimental, without the volume of full raw/debug logging."""
    _get_experimental_logger().info(f"{lp} {name} - {reason}")


def _warn_experimental_cmd_code(lp: str, name: str) -> None:
    """Log once per process per command name that this command uses a
    cmd_code PREDICTED (not confirmed against a real packet capture) by
    the length formula documented in docs/mesh_opcodes.md's "TCP relay
    envelope research" section - validated 3/3 against already-confirmed
    production commands (set_power/set_brightness/set_rgb/set_lightshow),
    but the source class that formula came from is itself flagged
    @Deprecated in the decompiled app, so treat it as a strong prediction,
    not a certainty. If this command doesn't behave as expected, please
    report it (device model + what happened) - see docs/mesh_opcodes.md.

    Every call (not just the first per process) is also recorded in the
    dedicated experimental-features log file - see _log_experimental().
    """
    _log_experimental(lp, name, "predicted (not confirmed) cmd_code")
    if name in _EXPERIMENTAL_CMDS_WARNED:
        return
    _EXPERIMENTAL_CMDS_WARNED.add(name)
    logger.warning(
        f"{lp} EXPERIMENTAL: '{name}' uses a predicted (not confirmed) cmd_code - "
        f"see docs/mesh_opcodes.md's 'TCP relay envelope research'. If this doesn't "
        f"work as expected, please report it (device model + observed behavior)."
    )


def _warn_experimental_group_targeting(lp: str, name: str) -> None:
    """Log once per process per command name that this command targets a
    group's MeshAddress (32768-65535) rather than a single device - unlike
    every other EXPERIMENTAL command in this file, op_code/cmd_code here
    are NOT predictions (this reuses an already-confirmed command exactly).
    What's unconfirmed is the ADDRESSING: whether device firmware actually
    responds to a group-range target as "the whole group," which has never
    been tested against real hardware - see docs/mesh_opcodes.md's "Groups
    control" section.

    Every call (not just the first per process) is also recorded in the
    dedicated experimental-features log file - see _log_experimental().
    """
    _log_experimental(lp, name, "unconfirmed group-address targeting")
    if name in _EXPERIMENTAL_CMDS_WARNED:
        return
    _EXPERIMENTAL_CMDS_WARNED.add(name)
    logger.warning(
        f"{lp} EXPERIMENTAL: '{name}' targets a group MeshAddress, which has never "
        f"been confirmed to work against real device firmware - see "
        f"docs/mesh_opcodes.md's 'Groups control' section. If this doesn't work as "
        f"expected, please report it (device model + observed behavior)."
    )


def _hub_envelope(payload: bytes) -> tuple[int, bool]:
    """Return (cmd_code, include_routing) for a hub-family command.

    The two values must move together: cmd_code counts every byte after
    the 8-byte header, so whether the 7-byte routing block is present
    changes it by exactly 7. Returning them as a pair is the whole point -
    eleven call sites previously hardcoded `8 + len(payload)`, and any
    future one that sets the flag without the length (or vice versa)
    would emit a packet whose declared length disagrees with its
    contents, which is far harder to debug than either shape being wrong.

    Selected by CYNC_HUB_ENVELOPE. See docs/hub_envelope_ab_test.md.
    """
    if _hub_envelope_mode() == "bare":
        return 1 + len(payload), False
    return 8 + len(payload), True


def _hub_envelope_mode() -> str:
    """The envelope choice, re-read on every command.

    Deliberately unlike every other CYNC_* setting, which cync_lan.const
    freezes at import time. This one exists to be flipped back and forth
    while A/B testing against real hardware, and an import-time read makes
    each flip cost a full Home Assistant restart - which in practice means
    most people would run the first arm and never the second, leaving the
    question open forever.

    Falls back to the import-time constant when the variable is unset, so
    CLI and Docker users who export it once still get what they asked for.
    """
    return os.environ.get("CYNC_HUB_ENVELOPE", CYNC_HUB_ENVELOPE).strip().casefold()


def _cloud_passthrough_enabled() -> bool:
    """Should new sessions be relayed to the vendor's cloud?

    Re-read per session rather than frozen at import, for the same reason as
    _hub_envelope_mode above: this is a thing people will want to turn on to
    reproduce something and off again afterwards, and an import-time read
    makes each flip cost a full Home Assistant restart.

    Deliberately not cached on the session either. A session that started
    before the option was turned on keeps whatever it started with, because
    joining a stream halfway hands the cloud a conversation with no
    handshake in front of it - see enable_passthrough's docstring.
    """
    raw = os.environ.get("CYNC_CLOUD_PASSTHROUGH")
    if raw is None:
        return CYNC_CLOUD_PASSTHROUGH
    return raw.strip().casefold() in ("1", "true", "yes", "on")


def _cloud_endpoint() -> tuple[str, int]:
    """Where the real cloud lives, re-read alongside the toggle itself."""
    host = os.environ.get("CYNC_CLOUD_IP", CYNC_CLOUD_IP).strip()
    try:
        port = int(os.environ.get("CYNC_CLOUD_PORT", CYNC_CLOUD_PORT))
    except ValueError:
        port = CYNC_CLOUD_PORT
    return host, port


def _warn_experimental_transport_unconfirmed(lp: str, name: str) -> None:
    """Log once per process per command name that this command's real
    envelope (in the decompiled app) is a PPP/HDLC-style, 0x7E-delimited-
    and-byte-stuffed frame (XlinkTranslatorKt.m14449a()/Xlink.m14391a()) -
    structurally unlike cync-lan's own confirmed TCP wire format, and
    traced to code already flagged @Deprecated as possibly the phone app's
    OLDER command channel. Whether this command rides over the same TCP
    relay cync-lan intercepts at all, or is BLE-GATT-specific, is
    genuinely unresolved - not just an unconfirmed cmd_code/target, but an
    open question about which transport carries it in practice. See
    docs/cync_automations.md's "HA -> Cync (writing)" section.

    Every call (not just the first per process) is also recorded in the
    dedicated experimental-features log file - see _log_experimental().
    """
    _log_experimental(lp, name, "unconfirmed real transport (may not be TCP at all)")
    if name in _EXPERIMENTAL_CMDS_WARNED:
        return
    _EXPERIMENTAL_CMDS_WARNED.add(name)
    logger.warning(
        f"{lp} EXPERIMENTAL: '{name}''s real envelope in the app is structurally "
        f"different from cync-lan's own wire format, and whether it even rides over "
        f"the same TCP relay at all is unconfirmed - see "
        f"docs/cync_automations.md's 'HA -> Cync (writing)' section. If this doesn't "
        f"work as expected, please report it (device model + observed behavior)."
    )


# ============================================================================
# Legacy Xlink/Frame HDLC notification correlation (create_scene/
# create_schedule's hub-allocated-ID response) - see
# src/cync_lan/packet/xlink_legacy.py's module docstring for full context.
#
# cync-lan's OUTGOING side for this whole command family (delete_scene,
# delete_schedule, toggle_automation, and now create_scene/create_schedule)
# does NOT emit a genuine Xlink/Frame HDLC frame - it sends the confirmed
# inner-payload bytes through cync-lan's own PacketBuilder envelope instead,
# per established precedent. That means there is no real msgId field cync-lan
# controls for the hub to echo back if it responds in its own native format.
# Correlation here is therefore by op_code ONLY, serialized per op_code via a
# lock (so a second concurrent create_scene() call simply waits its turn
# rather than racing to claim an ambiguous response) - not the (op_code,
# msgId) pairing the real app itself uses, since cync-lan has no msgId of its
# own to match against.
# How often one connection reports the same unknown mesh device. Matches the
# sightings the Home Assistant integration wants before it acts on one.
MAX_UNKNOWN_DEVICE_REPORTS = 3

_PENDING_XLINK_RESPONSES: Dict[int, "asyncio.Future"] = {}
_XLINK_RESPONSE_LOCKS: Dict[int, asyncio.Lock] = {}


def _get_xlink_response_lock(op_code: int) -> asyncio.Lock:
    lock = _XLINK_RESPONSE_LOCKS.get(op_code)
    if lock is None:
        lock = _XLINK_RESPONSE_LOCKS[op_code] = asyncio.Lock()
    return lock


# --- relayed Telink mesh notifications -------------------------------------
#
# A second, structurally unrelated reply channel to the Xlink/HDLC one above.
# Commands that go out as the 0x8E mesh-relay family are answered by a Telink
# mesh notification relayed back over the same TCP session, not by an HDLC
# frame - so they need their own pending-response table.
#
# The app's own notification registry is
# `services/devices/telink/NotificationType.java`, which maps a single opcode
# byte to a parser: QUERY_TIME is `(byte) -23` = 0xE9, answering the 0xE8
# request. Request/response there is op and op+1.
#
# Frame layout is Telink's standard `sno[3] src[2] dst[2] op vendor[2]
# par[10]`, which is why every parser in that registry reads its fields from
# offset 10 onwards - offset 10 is par[0].
#
# Rather than assume a fixed offset into whatever wrapper the relay used, the
# resolver below finds the two-byte vendor id and works outwards from it. That
# is what a real captured packet supports: an 0x83 whose inner data ran
# `1e 00 00 00 fa db 13 00 15 35 11 b7 00 b7 00 db 11 02 01 00 ...`, where the
# Telink frame starts 8 bytes in, `db` is the opcode and `11 02` the vendor id.
_TELINK_VENDOR_ID = b"\x11\x02"
_TELINK_PARAM_COUNT = 10

# NotificationType.QUERY_TIME - answers the 0xE8 query_device_time request.
TELINK_NOTIFY_QUERY_TIME = 0xE9

_PENDING_TELINK_NOTIFICATIONS: Dict[int, "asyncio.Future"] = {}
_TELINK_NOTIFICATION_LOCKS: Dict[int, asyncio.Lock] = {}


def _get_telink_notification_lock(op_code: int) -> asyncio.Lock:
    lock = _TELINK_NOTIFICATION_LOCKS.get(op_code)
    if lock is None:
        lock = _TELINK_NOTIFICATION_LOCKS[op_code] = asyncio.Lock()
    return lock


def try_resolve_telink_notification(packet_data: bytes) -> bool:
    """Sibling of try_resolve_xlink_notification for the 0x8E mesh-relay
    reply channel, called from the same "unknown ctrl_bytes" fallbacks.

    Locates the Telink vendor id (0x11 0x02) and reads the opcode from the
    byte before it and the 10 parameter bytes from after it. Resolves a
    pending wait registered for that opcode, if any.

    Returns True only when a frame was both recognised AND consumed by a
    waiter, so callers fall through to their existing unknown-packet logging
    in every other case - this never suppresses diagnostic visibility.
    """
    idx = packet_data.find(_TELINK_VENDOR_ID)
    # Need one byte before for the opcode and the full parameter block after.
    if idx < 1 or len(packet_data) < idx + 2 + _TELINK_PARAM_COUNT:
        return False
    op_code = packet_data[idx - 1]
    fut = _PENDING_TELINK_NOTIFICATIONS.get(op_code)
    if fut is None or fut.done():
        return False
    params = packet_data[idx + 2 : idx + 2 + _TELINK_PARAM_COUNT]
    fut.set_result(params)
    return True


async def _await_telink_notification(
    op_code: int, timeout: float = 10.0
) -> Optional[bytes]:
    """Wait for a relayed Telink notification with this opcode, returning its
    10 parameter bytes, or None on timeout."""
    async with _get_telink_notification_lock(op_code):
        fut: "asyncio.Future" = asyncio.get_event_loop().create_future()
        _PENDING_TELINK_NOTIFICATIONS[op_code] = fut
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            _PENDING_TELINK_NOTIFICATIONS.pop(op_code, None)


def try_resolve_xlink_notification(packet_data: bytes) -> bool:
    """Called from the receive loop's "unknown ctrl_bytes" fallback (both
    CyncTCPSession._handle_83_packet and _handle_73_mesh_control - the two
    places cync-lan's own confirmed 0x7E-bound-inner-data convention lands
    content it doesn't recognize). Attempts to decode `packet_data` as a
    legacy Xlink/Frame HDLC notification (see decode_xlink_frame) and, if
    its op_code matches an outstanding create_scene()/create_schedule()
    call, resolves that call's pending future with the raw notification
    payload.

    Returns True if the frame was successfully decoded AND consumed by a
    pending request - the caller should treat the packet as handled, not
    fall through to its existing unknown-packet logging. Returns False for
    every other case (not a well-formed Xlink frame at all, or a
    well-formed frame whose op_code nobody is currently waiting for) -
    callers fall through to their existing logging unchanged in that case,
    so this is purely additive and never suppresses real diagnostic
    visibility into genuinely unrecognized traffic.
    """
    from cync_lan.packet import decode_xlink_frame

    frame = decode_xlink_frame(packet_data)
    if frame is None:
        return False
    fut = _PENDING_XLINK_RESPONSES.get(frame.op_code)
    if fut is None or fut.done():
        return False
    fut.set_result(frame.payload)
    return True


async def _await_xlink_notification(
    op_code: int, timeout: float = 10.0
) -> Optional[bytes]:
    """Register a pending wait for a legacy Xlink/Frame HDLC notification
    with this op_code, then wait up to `timeout` seconds (10s matches the
    real app's own StatusNotificationQueryCommand default). Returns the raw
    notification payload, or None on timeout - a timeout is a normal,
    expected outcome here (not an error) given the still-unconfirmed
    question of whether this notification channel rides the same TCP relay
    cync-lan intercepts at all; see _warn_experimental_transport_unconfirmed.
    """
    async with _get_xlink_response_lock(op_code):
        fut = asyncio.get_event_loop().create_future()
        _PENDING_XLINK_RESPONSES[op_code] = fut
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            _PENDING_XLINK_RESPONSES.pop(op_code, None)


def _pick_command_sessions(
    tcp_pool: List["CyncTCPSession"], target_id: int, sub_id: int
) -> List["CyncTCPSession"]:
    """Choose which bridges a command goes out through.

    The target's own connection first, if it has a usable one, then random
    others up to CYNC_CMD_BROADCASTS. Picking all of them at random could
    leave the target's own connection out and rely on the mesh to relay the
    command, which a device out of Bluetooth range of the others never gets.
    From @nathandlawrence, baudneo/cync-lan#51.
    """
    count = min(CYNC_CMD_BROADCASTS, len(tcp_pool))
    own = None
    # A high byte of 0x80 and up is a group address, whose low byte is not a
    # device id. See set_group_power().
    if sub_id < 0x80:
        node = g.ncync_server.node_devices.get(target_id)
        session = node.tcp_session if node is not None else None
        # Membership in the pool is what says it is still connected:
        # tcp_session is not cleared when a session closes.
        own = next((s for s in tcp_pool if s is session), None)
        # Same test broadcast_control_command() applies before writing.
        if own is not None and (
            own.observe_only or not (own.ready_to_control or own.mitm_mode)
        ):
            own = None
    if own is None:
        return random.sample(tcp_pool, k=count)
    others = [s for s in tcp_pool if s is not own]
    return [own] + random.sample(others, k=max(0, count - 1))


async def broadcast_control_command(
    op: int,
    cmd_: int,
    target_id: int,
    sub_id: int,
    payload: bytes,
    m_cb: ControlMessageCallback,
    lp: str,
    repeat_op_code: bool = True,
    include_routing: bool = True,
) -> bool:
    """Build and broadcast a control packet to the TCP pool, targeting an
    arbitrary `target_id`.

    Returns True if the packet was actually written to at least one session,
    False if nothing went out - an empty eligible pool, or a pool where every
    session is in MITM mode and therefore deliberately not written to.

    Callers that only fire and forget can keep ignoring this. It matters to
    request/response callers, which otherwise sit through their full timeout
    waiting for a reply to a request that was never transmitted, and then
    report it as an unanswered query. See _query_hub().

    Extracted from CyncDevice.send_command() (a thin wrapper around this,
    always passing target_id=self.id) so commands that don't target a
    specific device - e.g. a home-wide scene activation, which has no
    CyncDevice to be `self` - can still go out through the same broadcast
    path. Pure extraction: byte-for-byte identical behavior to the
    pre-refactor send_command for any caller that does pass a real
    device's id.

    repeat_op_code: forwarded to PacketBuilder.build_control_packet - see
    its docstring. False for the 0x8E "mesh-relay" op family.

    include_routing: also forwarded. False drops the 7-byte routing block
    for hub-family commands; callers must take cmd_ from _hub_envelope()
    so the declared length matches. See docs/hub_envelope_ab_test.md.
    """
    tasks = []
    tcp_pool = await g.ncync_server.get_dev_tcp_pool()
    if not tcp_pool:
        logger.debug(
            f"{lp} no eligible TCP connections available for command broadcast"
        )
        return False

    tcp_connections = _pick_command_sessions(tcp_pool, target_id, sub_id)
    for bridge_device in tcp_connections:
        if bridge_device.ready_to_control or bridge_device.mitm_mode:
            cmsg_id = bridge_device.get_ctrl_msg_id_bytes()[0]

            inner_pkt = PacketBuilder.build_control_packet(
                msg_id=cmsg_id,
                target_id=target_id,
                sub_id=sub_id,
                op_code=op,
                cmd_code=cmd_,
                command_payload=payload,
                repeat_op_code=repeat_op_code,
                include_routing=include_routing,
            )

            full_packet = PacketBuilder.build_outer_packet(
                packet_type=0x73,
                queue_id=bridge_device.queue_id,
                inner_packet=inner_pkt,
            )

            # bridge_device.node can still be None here: ready_to_control is set
            # (in send_a3()) before the bridge's first MeshInfo response sets
            # node, so a command can race ahead of self-identification. These
            # are debug-only strings, but an unguarded .node.id crashed the
            # whole MQTT receive loop (uncaught AttributeError propagating out
            # of send_command), taking down MQTT state updates and command
            # handling until a manual restart.
            bridge_node_id = (
                bridge_device.node.id if bridge_device.node else "unidentified"
            )

            if bridge_device.observe_only is True:
                logger.debug(
                    f"{lp} MITM mode active for this device: {bridge_device.ip_address} (ID: {bridge_node_id})"
                    f" not writing data >>> \n\n{full_packet.hex(' ')}"
                )
            else:
                m_cb.id = cmsg_id
                m_cb.message = full_packet
                m_cb.sent_at = time.time()
                bridge_device.messages.control[cmsg_id] = m_cb
                tasks.append(bridge_device.write(full_packet))
                str_appnd = "..."
                if CYNC_RAW:
                    str_appnd = (
                        f" state to device ({bridge_device.ip_address}[{bridge_node_id}|queue_id: {bridge_device.queue_id.hex(' ')}):\n"
                        f"HEX: {full_packet.hex(' ')}\n"
                        f"INT: {bytes2list(full_packet)}\n"
                    )
                    logger.debug(f"{lp} Sending{str_appnd}")

    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        failures = [r for r in results if isinstance(r, BaseException)]
        for exc in failures:
            logger.warning(f"{lp} write to a bridge failed: {exc!r}")
        if len(failures) == len(results):
            raise failures[0]
        return True
    return False


async def set_group_power(group_id: int, state: int) -> None:
    """EXPERIMENTAL: turns every device in a group on/off in one broadcast,
    by targeting the group's own MeshAddress instead of a single device.

    Unlike every other EXPERIMENTAL command in this module, op_code/cmd_code
    here are NOT predictions - this reuses set_power's already-confirmed
    0xD0/0x0D exactly, byte-for-byte (see the "Confirmed, already shipping
    in production" table in docs/mesh_opcodes.md). What's unconfirmed is the
    ADDRESSING itself.

    A real-hardware trace found `broadcast_control_command`'s `target_id`
    and `sub_id` parameters were never two independent fields - together
    they already ARE the outer envelope's one 2-byte little-endian
    MeshAddress (`target_id` = low byte, `sub_id` = high byte). Every
    existing single-device command just always hardcodes sub_id=0x00,
    which happens to also be correct for non-multi-gang devices, so nobody
    noticed the high byte was live. Group addresses (32768-65535, exactly
    the `group_id` key cync-lan's own parsed `groups` dict already uses -
    see cloud_api.py's `raw_group["groupID"]`) fit entirely inside that same
    16-bit space - splitting one into (target_id, sub_id) needs no
    PacketBuilder changes at all, since `_require_u8` already accepts any
    byte 0-255 in both fields.

    What's NOT confirmed: whether device firmware actually treats a
    group-range target as "respond as the whole group" - the one real 0x8E
    packet capture available used broadcast 0xFFFF, which is byte-identical
    under both the old and new addressing model and doesn't independently
    prove this. Separately, the app's own multi-device command path looks
    like a per-device fan-out loop, not evidence it ever relies on a true
    group broadcast. See docs/mesh_opcodes.md's "Groups control" section.

    group_id: the full 32768+ group MeshAddress, matching cync-lan's own
    groups dict key exactly (not an offset from 32768).
    """
    lp = "set_group_power:"
    _warn_experimental_group_targeting(lp, "set_group_power")
    if not (0 <= group_id <= 0xFFFF):
        logger.error(f"{lp} Invalid group_id: {group_id} must be 0-65535")
        return
    if state not in (0, 1):
        logger.error(f"{lp} Invalid state: {state} must be 0 or 1")
        return
    target_id = group_id & 0xFF
    sub_id = (group_id >> 8) & 0xFF
    op = 0xD0
    cmd_ = 0x0D
    payload = struct.pack(">BBBBB", 0x11, 0x02, state, 0x00, 0x00)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(op, cmd_, target_id, sub_id, payload, m_cb, lp)


async def identify_raw_device(dev_id: int, on: bool = True, sub_id: int = 0x00) -> None:
    """EXPERIMENTAL: same command as CyncDevice.identify(), but targets a raw
    MeshAddress directly instead of a CyncDevice.

    For a device that is physically present on the mesh (answers status
    broadcasts, has a real dev_id) but isn't in node_devices - not owned by,
    or removed from, the Cync account - so there is no CyncDevice to call
    .identify() on. Same op/payload as CyncDevice.identify(); only the
    addressing differs, going straight through broadcast_control_command()
    the way set_group_power() and execute_scene() do for the same reason.

    See CyncDevice.identify()'s docstring for the command itself (confirmed
    on real hardware, 0x8E mesh-relay family, IdentifyDeviceCommand.java).
    The device keeps announcing until told to stop; call again with on=False.
    """
    lp = "identify_raw_device:"
    _warn_experimental_cmd_code(lp, "identify_raw_device")
    if not (0 <= dev_id <= 0xFF):
        logger.error(f"{lp} Invalid dev_id: {dev_id} must be 0-255")
        return
    payload = struct.pack(">BBBBB", 0xF7, 0x11, 0x02, 0x03, 1 if on else 2)
    cmd_ = 7 + len(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        0x8E, cmd_, dev_id, sub_id, payload, m_cb, lp, repeat_op_code=False
    )


async def execute_scene(scene_id: int) -> None:
    """EXPERIMENTAL: activates a saved Cync Scene (a named multi-device
    state snapshot, see docs/cync_automations.md).

    Corrected after a real-hardware test of the sibling command
    set_indicator_led (same op family) came back a total no-op: tracing
    ExecuteSceneCommand's actual send path in the decompiled app
    (XlinkDeviceManager.CommandDelegate.h(), same as
    SetStatusIndicatorSettingsCommand/SetMotionSensorSettingsCommand) shows
    the real outer op is a hardcoded 0x8E "mesh-relay" op, not the
    0xEF/0xF7-family bytes those command classes' own opcode arrays
    (misleadingly close to a real op_code field) start with - those bytes
    are actually the payload's own leading byte. Independently confirmed
    against a real captured packet (docs/debugging_sessions/3 devices/
    Plug - Toggle Power/Plug.md) whose checksum only balances with op=0x8E
    and no repeated op_code byte before the payload - see
    PacketBuilder.build_control_packet's repeat_op_code param.

    Scenes are home-wide, not tied to any specific device - there's no
    CyncDevice to be `self` here, unlike every other command in this
    module, so this goes straight through broadcast_control_command()
    with target_id=0x00 (MeshAddress's documented "none/self/unassigned"
    sentinel, see docs/mesh_opcodes.md - the real capture used a
    target_id/sub_id of 0xFF/0xFF instead for its own broadcast-style
    command, so this is still an additional, separate, unconfirmed guess
    on top of the now-corrected op/cmd_/payload).

    cmd_ (0x0C) is PREDICTED, not confirmed - see
    _warn_experimental_cmd_code and docs/mesh_opcodes.md.
    """
    lp = "execute_scene:"
    _warn_experimental_cmd_code(lp, "execute_scene")
    if not (0 <= scene_id <= 255):
        logger.error(f"{lp} Invalid scene_id: {scene_id} must be 0-255")
        return
    op = 0x8E
    cmd_ = 0x0C
    # Payload: 0xEF (leading discriminator byte, previously mistaken for the
    # outer op) + 0x11, 0x02, scene_id, 0x01 - 5 bytes.
    payload = struct.pack(">BBBBB", 0xEF, 0x11, 0x02, scene_id, 0x01)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, repeat_op_code=False
    )


async def delete_scene(scene_id: int) -> None:
    """EXPERIMENTAL: deletes a saved Cync Scene.

    Unlike execute_scene, the outer op_code here (0x1F) is directly
    confirmed - DeleteSceneHubCommand.java writes it verbatim as
    XlinkCommandCode.HUB_DELETE_SCENE, not hidden behind a hardcoded-0x8E
    relay the way SetStatusIndicatorSettingsCommand/etc. were. What's
    unconfirmed is different and deeper: the real app builds this
    command's actual wire frame via XlinkTranslatorKt.m14449a()/
    Xlink.m14391a() - a PPP/HDLC-style, 0x7E-delimited-and-byte-stuffed
    frame structurally unlike cync-lan's own confirmed TCP wire format,
    traced to code already flagged @Deprecated as possibly the phone
    app's OLDER command channel (see docs/cync_automations.md's "HA ->
    Cync (writing)" section). Whether this command even rides over the
    same TCP relay cync-lan intercepts at all is genuinely unresolved -
    this sends the confirmed payload through cync-lan's own PacketBuilder
    envelope anyway, as a real-hardware experiment. See
    _warn_experimental_transport_unconfirmed.

    Payload: sceneId as a 2-byte little-endian int (confirmed via
    DeleteSceneHubCommand.java's WriteBuffer.m14444d() call - not 1 byte
    like execute_scene's own sceneId field, a real inconsistency in the
    app's own code, not an assumption here).

    target_id/sub_id: no MeshAddress field found anywhere in the real
    app's payload for this command - 0x00/0x00 used as a guessed
    sentinel, same precedent as execute_scene.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "delete_scene:"
    _warn_experimental_cmd_code(lp, "delete_scene")
    _warn_experimental_transport_unconfirmed(lp, "delete_scene")
    if not (0 <= scene_id <= 0xFFFF):
        logger.error(f"{lp} Invalid scene_id: {scene_id} must be 0-65535")
        return
    op = 0x1F
    payload = struct.pack("<H", scene_id)
    # cmd_code is the length of everything after the 8-byte header:
    # routing(7) + op_prefix(1, because repeat_op_code defaults True for this
    # hub-command family) + payload. This read `7 + len(payload)` - the
    # 0x8E-mesh-relay form, where the payload already carries its own inner
    # opcode array and no op_prefix byte is emitted. These hub commands are
    # not that family: their payload is bare (delete_scene's is just a u16),
    # so the op_code IS emitted and the length field was one byte short.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


async def delete_schedule(schedule_id: int) -> None:
    """EXPERIMENTAL: deletes a saved Cync Schedule (a time+day-of-week
    trigger that fires a scene). See delete_scene()'s docstring for the
    full explanation of what's confirmed (op_code) vs. genuinely
    unresolved (which transport this rides over) - identical situation,
    different command.

    Payload: scheduleId as a 2-byte little-endian int (confirmed via
    DeleteScheduleHubCommand.java's WriteBuffer.m14444d() call).

    target_id/sub_id: 0x00/0x00 guessed sentinel, same precedent as
    execute_scene/delete_scene.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "delete_schedule:"
    _warn_experimental_cmd_code(lp, "delete_schedule")
    _warn_experimental_transport_unconfirmed(lp, "delete_schedule")
    if not (0 <= schedule_id <= 0xFFFF):
        logger.error(f"{lp} Invalid schedule_id: {schedule_id} must be 0-65535")
        return
    op = 0x94
    payload = struct.pack("<H", schedule_id)
    # cmd_code is the length of everything after the 8-byte header:
    # routing(7) + op_prefix(1, because repeat_op_code defaults True for this
    # hub-command family) + payload. This read `7 + len(payload)` - the
    # 0x8E-mesh-relay form, where the payload already carries its own inner
    # opcode array and no op_prefix byte is emitted. These hub commands are
    # not that family: their payload is bare (delete_scene's is just a u16),
    # so the op_code IS emitted and the length field was one byte short.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


async def toggle_automation(schedule_id: int, scene_id: int, enabled: bool) -> None:
    """EXPERIMENTAL: enables/disables a saved Cync Schedule without
    deleting it. See delete_scene()'s docstring for the general
    explanation of what's confirmed (op_code) vs. this command family's
    real-vs-BLE transport question.

    UPDATE, follow-up research: traced this command's one real call site,
    RoutinesService.applyScheduleEnabled() - it picks between
    ToggleAutomationHubCommand (this payload) and a sibling
    ToggleAutomationCommand based on whether a WiFi hub device controller
    exists for the schedule's location, NOT a version/feature gate. When
    one exists, dispatch goes through hubDeviceController.mo14149i() - the
    exact same call path already used by the other Hub Scenes/Schedules
    commands (create/delete scene/schedule) elsewhere in that same file.
    Since cync-lan's own target hardware (WiFi bulbs/plugs bridging BLE
    mesh devices) always has a WiFi hub in this sense, this is the branch
    that applies. This raises confidence that this payload is the right
    one for cync-lan's use case - by structural analogy to the other
    already-shipped Hub commands sharing the identical dispatch path - but
    it does NOT independently confirm the actual wire bytes (still built
    via the PPP/HDLC-style Xlink.a() framer, still not proven to ride the
    same TCP relay cync-lan intercepts). Treat as "same confidence as the
    other 2 wired-in Hub commands," not as fully resolved.

    Payload: 52 bytes total, confirmed field-by-field via
    ToggleAutomationHubCommand.java's WriteBuffer calls (each a
    fixed-width method, no width ambiguity):
      [0:2]   scheduleId, uint16 LE
      [2:6]   sceneId, uint32 LE (the SAME underlying field is written
              2-byte-wide in delete_scene() and 4-byte-wide here - a real
              app-code inconsistency, not a bug in this implementation)
      [6:32]  26 zero-padding bytes
      [32:34] 0, uint16 LE
      [34]    enabled flag, 1 byte (0/1)
      [35]    0, 1 byte
      [36:52] 16 zero bytes

    target_id/sub_id: 0x00/0x00 guessed sentinel, same precedent as
    execute_scene/delete_scene/delete_schedule.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "toggle_automation:"
    _warn_experimental_cmd_code(lp, "toggle_automation")
    _warn_experimental_transport_unconfirmed(lp, "toggle_automation")
    if not (0 <= schedule_id <= 0xFFFF):
        logger.error(f"{lp} Invalid schedule_id: {schedule_id} must be 0-65535")
        return
    if not (0 <= scene_id <= 0xFFFFFFFF):
        logger.error(f"{lp} Invalid scene_id: {scene_id} must be 0-4294967295")
        return
    op = 0x93
    payload = (
        struct.pack("<H", schedule_id)
        + struct.pack("<I", scene_id)
        + bytes(26)
        + struct.pack("<H", 0)
        + struct.pack(">B", 1 if enabled else 0)
        + struct.pack(">B", 0)
        + bytes(16)
    )
    # cmd_code is the length of everything after the 8-byte header:
    # routing(7) + op_prefix(1, because repeat_op_code defaults True for this
    # hub-command family) + payload. This read `7 + len(payload)` - the
    # 0x8E-mesh-relay form, where the payload already carries its own inner
    # opcode array and no op_prefix byte is emitted. These hub commands are
    # not that family: their payload is bare (delete_scene's is just a u16),
    # so the op_code IS emitted and the length field was one byte short.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


async def set_time(
    when: Optional[datetime.datetime] = None, us_style_dst: Optional[bool] = None
) -> None:
    """EXPERIMENTAL: set the clock a hub runs its native Schedules from.

    The counterpart to query_device_time(). Cync Schedules fire off the
    hub's own clock, so a drifted hub runs them at the wrong moment and
    nothing in Home Assistant can compensate.

    Confirmed via SetTimeCommand.java (real op_code (byte)64 = 0x40).
    17-byte WriteBuffer, of which 9 are written:

        [0:4]  epoch seconds at the given UTC offset (4-byte LE)
        [4]    UTC offset whole hours, signed
        [5]    remaining offset minutes (0 for whole-hour zones)
        [6]    DST flag
        [7:9]  {0x01, 0x00}
        [9:17] zero padding, genuinely on the wire

    The DST flag is the app's own heuristic, reproduced here rather than
    improved on: it writes minutes=0, flag=1 when the zone id starts with
    "America", and minutes=<remainder>, flag=0 otherwise. That is a string
    prefix test on a timezone name, not a real DST calculation, so
    `us_style_dst` is exposed to override it; left as None it follows the
    app by checking for an America/* zone.

    `when` defaults to now in the local timezone. Naive datetimes are
    assumed local.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "set_time:"
    _warn_experimental_cmd_code(lp, "set_time")
    _warn_experimental_transport_unconfirmed(lp, "set_time")

    if when is None:
        when = datetime.datetime.now().astimezone()
    elif when.tzinfo is None:
        when = when.astimezone()

    offset = when.utcoffset() or datetime.timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    hours = int(total_minutes / 60)
    minutes_remainder = total_minutes - hours * 60

    if us_style_dst is None:
        tz_name = str(when.tzinfo) if when.tzinfo else ""
        us_style_dst = tz_name.startswith("America")

    if us_style_dst:
        # Matches the app exactly: it zeroes the minute remainder in this
        # branch, which is harmless only because America/* zones are all
        # whole-hour offsets.
        minutes_byte, dst_byte = 0, 1
    else:
        minutes_byte, dst_byte = minutes_remainder, 0

    payload = (
        struct.pack("<i", int(when.timestamp()))
        + struct.pack("<b", hours)
        + struct.pack("<b", minutes_byte)
        + struct.pack(">B", dst_byte)
        + bytes([0x01, 0x00])
        + bytes(8)
    )
    # See delete_scene() for why this is 8 and not 7.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        0x40, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


async def delete_automation(schedule_id: int) -> None:
    """EXPERIMENTAL: removes the trigger binding a Schedule fires on.

    Closes an obvious gap: create_schedule (0x92), toggle_automation (0x93)
    and delete_schedule (0x94) all exist, but nothing removed the automation
    binding add_automation (0x95) creates.

    Confirmed via DeleteAutomationHubCommand.java (real op_code (byte)-105 =
    0x97, dispatched through XlinkTranslatorKt.m14449a() - the hub-command
    path where the byte argument IS the outer op_code). Payload is a
    6-byte WriteBuffer with only scheduleId written as a 2-byte
    little-endian int, so the last 4 bytes are zero padding that is
    genuinely on the wire, not an artifact.

    cmd_ is PREDICTED via the length formula, not confirmed, and the
    transport carries the same unconfirmed caveat as its siblings.
    """
    lp = "delete_automation:"
    _warn_experimental_cmd_code(lp, "delete_automation")
    _warn_experimental_transport_unconfirmed(lp, "delete_automation")

    op = 0x97
    payload = struct.pack("<H", schedule_id) + bytes(4)
    # See delete_scene() for why this is 8 and not 7.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


async def delete_group(group_address: int) -> None:
    """EXPERIMENTAL: deletes a device group from the mesh.

    The delete counterpart to set_group_membership's 0xD7. Takes a group
    MeshAddress, not a group index - MeshAddress.java's
    GROUP_ADDRESS_RANGE is 32768..65535 with groupId = address - 32768 (see
    docs/mesh_opcodes.md's "Groups control").

    Confirmed via DeleteGroupHubCommand.java (real op_code (byte)50 = 0x32).
    Payload: the group address as a 2-byte little-endian UShort.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "delete_group:"
    _warn_experimental_cmd_code(lp, "delete_group")
    _warn_experimental_transport_unconfirmed(lp, "delete_group")

    if not (0 <= group_address <= 0xFFFF):
        logger.error(f"{lp} group_address must fit in 16 bits, got {group_address}")
        return

    op = 0x32
    payload = struct.pack("<H", group_address)
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


# Consecutive unanswered queries, per command name. Used only to keep the
# timeout warning from repeating forever - see _query_hub().
_HUB_QUERY_MISSES: Dict[str, int] = {}

# After this many consecutive misses, drop the warning to debug. Small on
# purpose: if the first few tries all go unanswered, the command family does
# not work on this hardware and repeating the line adds nothing.
_HUB_QUERY_MISS_GIVE_UP = 3


async def _query_hub(
    op: int, name: str, timeout: float, buffer_len: int
) -> Optional[bytes]:
    """Send one of the hub's read-only query commands and wait for its reply.

    Every one of them writes nothing into its WriteBuffer, so the request is
    `buffer_len` zero bytes - the allocation size is the wire size, since the
    buffer is sent whole (see docs/mesh_opcodes.md's "Hub command family").

    Returns the raw notification payload, or None on timeout. A timeout is a
    normal outcome here, not an error: whether this notification channel
    rides the TCP relay cync-lan intercepts is still unresolved.
    """
    lp = f"{name}:"
    _warn_experimental_cmd_code(lp, name)
    _warn_experimental_transport_unconfirmed(lp, name)

    payload = bytes(buffer_len)
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    sent = await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )

    # Nothing went out, so nothing can come back. Waiting the full timeout
    # here would block the caller for `timeout` seconds and then report the
    # result as an unanswered query, which reads as a protocol problem when
    # it is just an empty pool - normal while devices are reconnecting after
    # a restart, and the reason a Home Assistant hub sensor logged both a
    # timeout warning and HA's own "taking over 10 seconds" every poll for
    # the whole reconnect window.
    if not sent:
        logger.debug(
            f"{lp} not sent - no eligible TCP connection, so skipping the "
            f"{timeout}s wait for a reply"
        )
        return None

    response = await _await_xlink_notification(op, timeout=timeout)
    if response is None:
        # Only warn on the transition into failure, not on every poll. These
        # are polled sensors, so an unsupported command family would
        # otherwise emit this line forever - measured at ~5,700 lines a day
        # on real hardware. The state is still visible at debug level.
        misses = _HUB_QUERY_MISSES.get(name, 0) + 1
        _HUB_QUERY_MISSES[name] = misses
        message = (
            f"{lp} No response within {timeout}s - either this notification "
            f"channel doesn't ride the TCP relay cync-lan intercepts, or no "
            f"connected device answered."
        )
        if misses == 1:
            logger.warning(message)
        elif misses == _HUB_QUERY_MISS_GIVE_UP:
            logger.warning(
                f"{message} This has now failed {misses} times in a row, so "
                f"further failures will be logged at debug level only. This "
                f"command family is experimental and its transport is "
                f"unconfirmed; if it never answers on your hardware, disable "
                f"the entity that polls it."
            )
        else:
            logger.debug(f"{message} (consecutive failures: {misses})")
    elif _HUB_QUERY_MISSES.pop(name, 0):
        logger.info(f"{lp} answered again after previously timing out")
    return response


async def query_hub_info(timeout: float = 10.0) -> Optional[Dict[str, str]]:
    """EXPERIMENTAL: read a hub's firmware version, MAC and setup code.

    Confirmed via QueryHubInfoCommand.java (op_code (byte)75 = 0x4B, empty
    64-byte request). Response (HubInfoNotification.XlinkParser): four fixed
    16-byte NUL-padded ASCII fields - firmware major, firmware minor, MAC,
    setup code - 64 bytes total. The two firmware halves are joined with a
    dot, exactly as the real app does.

    Returns None on timeout or a short reply.
    """
    response = await _query_hub(0x4B, "query_hub_info", timeout, 64)
    if response is None:
        return None
    if len(response) < 64:
        logger.error(
            f"query_hub_info: malformed response (expected >=64 bytes, got {len(response)})"
        )
        return None

    def _field(index: int) -> str:
        raw = response[index * 16 : (index + 1) * 16]
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()

    return {
        "firmware_version": f"{_field(0)}.{_field(1)}",
        "mac": _field(2),
        "setup_code": _field(3),
    }


async def query_device_time(
    timeout: float = 10.0, hub_product: bool = False
) -> Optional[datetime.datetime]:
    """Read the clock a device believes it is running on.

    Worth having because native Cync Schedules fire off this clock, not off
    Home Assistant's - a device whose time has drifted runs its automations
    at the wrong moment, and nothing else exposes that.

    There are two entirely different ways to ask, and which one is correct
    depends on the product. QueryDeviceTimeCommand.N() branches on
    `getDeviceType().getProductType().f31219d`:

        if (!...f31219d) { DefaultImpls.c(TELINK_OPCODE_BYTES, ...) }   <- 0x8E
        ... else WriteBuffer(64) + XlinkTranslator.a(msgId, (byte) 70)  <- 0x46

    and that flag is the last argument of ProductType's constructor, set true
    for exactly two entries:

        new ProductType("Sol",    15, "Sol",     false, groupPolicy,  true)
        new ProductType("CReach", 16, "C-Reach", false, groupPolicy4, true)

    Every other product - Light, Plug, Switch, FanSpeedSwitch, Downlight, the
    strips - is false and takes the 0x8E branch. So the 0x46 hub-envelope
    form this used to send unconditionally is correct only for a Sol lamp or
    a C-Reach hub, and silently unanswered on everything else. Pass
    hub_product=True for those two; the default is the branch that covers
    every other device.

    The 0x8E branch sends the Companion's TELINK_OPCODE_BYTES, which decode
    as `E8 11 02 10` - opcode 0xE8, Telink vendor id 0x1102, one parameter -
    and is answered by notification opcode 0xE9
    (NotificationType.QUERY_TIME). Its reply is the Telink layout, read from
    par[0] onwards: year as a 2-byte little-endian int, then month, day,
    hour, minute, second, then a DST marker and a packed UTC offset.

    The 0x46 branch is answered by DeviceTimeNotification.XlinkParser
    instead: the same year/month/day/hour/minute/second, but no DST or
    offset. The two layouts are not interchangeable.

    Returned naive in both cases - the offset the Telink layout carries is
    the device's configured UTC offset, not a timezone, and applying it here
    would silently reinterpret the wall-clock reading the caller wants.
    """
    if hub_product:
        response = await _query_hub(0x46, "query_device_time", timeout, 64)
        if response is None:
            return None
        if len(response) < 7:
            logger.error(
                f"query_device_time: malformed response (expected >=7 bytes, got {len(response)})"
            )
            return None
        year = struct.unpack_from("<H", response, 0)[0]
        month, day, hour, minute, second = response[2:7]
    else:
        params = await _query_device_time_telink(timeout)
        if params is None:
            return None
        year = struct.unpack_from("<H", params, 0)[0]
        month, day, hour, minute, second = params[2:7]

    try:
        return datetime.datetime(year, month, day, hour, minute, second)
    except ValueError as err:
        logger.error(f"query_device_time: device reported an invalid date/time: {err}")
        return None


async def _query_device_time_telink(timeout: float) -> Optional[bytes]:
    """Send query_device_time the way the app sends it to everything that is
    not a Sol lamp or a C-Reach hub, and return the reply's parameter bytes.

    op 0x8E with repeat_op_code=False is the mesh-relay envelope already
    proven on hardware for the rest of this family (indicator LED, motion
    sensor settings, scenes) - see set_indicator_led for how that op was
    established. cmd_ is 7 + len(payload), consistent with every other 0x8E
    command here: 5 bytes -> 0x0C, 7 -> 0x0E, 13 -> 0x14, so 4 -> 0x0B.

    Broadcast rather than addressed to one device, which the app permits for
    this command specifically: the "doesn't support non-self destination"
    guard in DeviceServiceDefault.sendBroadcastCommand() keys off
    DeviceCommand.m(), and QueryDeviceTimeCommand leaves that false.
    QueryHubInfoCommand and QueryHubMeshNameAndPasswordCommand both set it
    true, which is why those two cannot be broadcast the way this one can.
    """
    lp = "query_device_time:"
    payload = bytes([0xE8, 0x11, 0x02, 0x10])
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    sent = await broadcast_control_command(
        0x8E,
        7 + len(payload),
        0x00,
        0x00,
        payload,
        m_cb,
        lp,
        repeat_op_code=False,
    )
    if not sent:
        logger.debug(
            f"{lp} not sent - no eligible TCP connection, so skipping the "
            f"{timeout}s wait for a reply"
        )
        return None

    params = await _await_telink_notification(TELINK_NOTIFY_QUERY_TIME, timeout)
    if params is None:
        misses = _HUB_QUERY_MISSES.get("query_device_time", 0) + 1
        _HUB_QUERY_MISSES["query_device_time"] = misses
        message = (
            f"{lp} No response within {timeout}s to the 0x8E/0xE8 form. "
            f"Expected notification opcode "
            f"0x{TELINK_NOTIFY_QUERY_TIME:02X} did not arrive."
        )
        if misses == 1:
            logger.warning(message)
        elif misses == _HUB_QUERY_MISS_GIVE_UP:
            logger.warning(
                f"{message} This has now failed {misses} times in a row, so "
                f"further failures will be logged at debug level only."
            )
        else:
            logger.debug(f"{message} (consecutive failures: {misses})")
        return None

    _HUB_QUERY_MISSES.pop("query_device_time", None)
    return params


async def query_sol_config(timeout: float = 10.0) -> Optional[Dict[str, bool]]:
    """EXPERIMENTAL: read a Sol lamp's display configuration.

    Confirmed via QuerySolConfigCommand.java (op_code (byte)-83 = 0xAD, empty
    64-byte request). Response (SolConfigNotification.XlinkParser): three
    bytes, each a boolean - show_clock, show_timer,
    show_mic_privacy_mode_light (names taken verbatim from SolConfig.java's
    own toString).
    """
    response = await _query_hub(0xAD, "query_sol_config", timeout, 64)
    if response is None:
        return None
    if len(response) < 3:
        logger.error(
            f"query_sol_config: malformed response (expected >=3 bytes, got {len(response)})"
        )
        return None
    return {
        "show_clock": response[0] != 0,
        "show_timer": response[1] != 0,
        "show_mic_privacy_mode_light": response[2] != 0,
    }


async def query_hub_mesh_credentials(
    timeout: float = 10.0,
) -> Optional[Tuple[str, str]]:
    """EXPERIMENTAL: ask a connected hub for the BTLE mesh's name and
    password, returning them as `(mesh_name, mesh_password)`.

    These are the two values every Telink pairing derivation needs:
    `cync_lan.ble_provision.key_encrypt()` and `generate_sk()` both build
    their AES key from `XOR(pad16(name), pad16(password))`. Today
    `ble_provision` can only work against a factory-default device, because
    the only credentials it knows are the factory constants
    (`FACTORY_MESH_NAME`/`FACTORY_MESH_PASSWORD`). With this, an
    already-provisioned mesh's real credentials can be read off the LAN
    instead of being unavailable.

    Confirmed via `QueryHubMeshNameAndPasswordCommand.java` (op_code
    `(byte) -118` = 0x8A, dispatched through
    `XlinkTranslatorKt.m14449a(seq, op, buffer)` - the hub-command path
    where the byte argument IS the real outer op_code, unlike the
    0x8E-mesh-relay family). The request writes nothing into its
    `WriteBuffer(64)`, so the payload is 64 zero bytes.

    Response (`HubMeshNameAndPasswordNotification.XlinkParser`, confirmed):
    two fixed 48-byte NUL-padded ASCII fields, 96 bytes total -
    `[0:48]` mesh name, `[48:96]` mesh password.

    cmd_ is PREDICTED via the length formula, not confirmed, and the
    response channel carries the same unconfirmed-transport caveat as
    create_scene() - see `_await_xlink_notification()`. Returns None on
    timeout or a malformed reply.

    SECURITY: the returned password is the mesh's real shared secret.
    Callers must not log it; this function deliberately logs only the name.
    """
    lp = "query_hub_mesh_credentials:"
    _warn_experimental_cmd_code(lp, "query_hub_mesh_credentials")
    _warn_experimental_transport_unconfirmed(lp, "query_hub_mesh_credentials")

    op = 0x8A
    payload = bytes(64)
    # See delete_scene() for why this is 8 and not 7: routing(7) +
    # op_prefix(1) + payload, and this hub-command family does emit the
    # op_prefix byte.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )

    response = await _await_xlink_notification(op, timeout=timeout)
    if response is None:
        logger.warning(
            f"{lp} No response received within {timeout}s - either this "
            f"notification channel doesn't ride the TCP relay cync-lan "
            f"intercepts (see docstring), or no connected device answered."
        )
        return None
    if len(response) < 96:
        logger.error(
            f"{lp} Malformed response (expected >=96 bytes, got {len(response)})"
        )
        return None

    mesh_name = response[0:48].split(b"\x00", 1)[0].decode("utf-8", "replace")
    mesh_password = response[48:96].split(b"\x00", 1)[0].decode("utf-8", "replace")
    if not mesh_name:
        logger.error(f"{lp} Response contained an empty mesh name")
        return None
    # Never log mesh_password - it is the mesh's shared secret.
    logger.info(f"{lp} Retrieved mesh credentials for network '{mesh_name}'")
    return mesh_name, mesh_password


async def create_scene(name: str, timeout: float = 10.0) -> Optional[int]:
    """EXPERIMENTAL: creates a new, empty Cync Scene, returning the
    Hub-allocated scene_id - or None if no response arrives within
    `timeout` seconds (see below; a normal, expected outcome, not an
    error). Use CyncDevice.add_to_scene() afterward to give the new scene
    per-device state.

    Confirmed via CreateSceneHubCommand.java: real op_code
    HUB_CREATE_SCENE = 0x10 (XlinkCommandCode.java) - not the 0x8E-relay
    family. Payload (CreateSceneRequest.getF38055a() via PackKt.m14453a()):
    a String30-encoded name (UTF-8 bytes, truncated/zero-padded to exactly
    30 bytes - Java's Arrays.copyOf semantics: shorter names are
    zero-padded, longer names silently truncated at the byte level, which
    can split a multi-byte UTF-8 character if the name is long - matches
    the real app's own behavior exactly, not a bug here) + a 2-byte
    little-endian iconId (always 0 - the real app never sets a non-zero
    icon via this path) + 18 zero-padding bytes = 50 bytes total.

    Unlike delete_scene/delete_schedule/toggle_automation, this command's
    whole purpose is to get an ID cync-lan doesn't get to choose - the Hub
    allocates one and reports it back asynchronously via
    HubCreateSceneNotification. This is the first command in this file
    that reads a response back off the wire at all - see
    src/cync_lan/packet/xlink_legacy.py and _await_xlink_notification()
    for the (also experimental, also transport-unconfirmed) decoder this
    relies on. Confirmed response payload
    (HubCreateSceneNotification.XlinkParser): 1-byte errorCode + 2-byte
    little-endian scene_id.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "create_scene:"
    _warn_experimental_cmd_code(lp, "create_scene")
    _warn_experimental_transport_unconfirmed(lp, "create_scene")
    name_bytes = name.encode("utf-8")[:30].ljust(30, b"\x00")
    op = 0x10
    payload = name_bytes + struct.pack("<H", 0) + bytes(18)
    # See delete_scene() for why this is 8 and not 7: routing(7) +
    # op_prefix(1) + payload, and this hub-command family does emit the
    # op_prefix byte.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )

    response = await _await_xlink_notification(op, timeout=timeout)
    if response is None:
        logger.warning(
            f"{lp} No response received within {timeout}s - either this "
            f"notification channel doesn't ride the TCP relay cync-lan "
            f"intercepts (see docstring), or the create itself failed silently."
        )
        return None
    if len(response) < 3:
        logger.error(
            f"{lp} Malformed response (expected >=3 bytes, got {len(response)})"
        )
        return None
    error_code = response[0]
    scene_id = struct.unpack_from("<H", response, 1)[0]
    if error_code != 0:
        logger.error(f"{lp} Hub reported errorCode={error_code} for scene {name!r}")
        return None
    logger.info(f"{lp} Created scene {name!r} -> scene_id={scene_id}")
    return scene_id


async def create_schedule(
    scene_id: int, enabled: bool = True, timeout: float = 10.0
) -> Optional[int]:
    """EXPERIMENTAL: allocates a new Cync Schedule bound to an existing
    scene_id, returning the Hub-allocated schedule_id - or None on timeout,
    same shape/caveats as create_scene() (read that docstring first).

    This command ONLY allocates a bare schedule_id and records the target
    scene_id + enabled flag - it does NOT set a day-of-week/time trigger.
    Confirmed via CreateScheduleHubCommand.java
    (RoutinesService.m14800Q(), "getNextScheduleId") - call
    add_automation() immediately after this to give the schedule an
    actual trigger; without that follow-up call the schedule exists but
    never fires (matches the real app's own two-command sequence exactly
    - see docs/cync_automations.md's Recommendation item 5).

    Payload: 50 bytes, confirmed field-by-field via
    CreateScheduleHubCommand.java's WriteBuffer calls: sceneId (4-byte LE,
    offset 0-3) + 26 zero-padding bytes (offset 4-29) + a zero uint16
    (offset 30-31) + the enabled flag (1 byte, offset 32) + a zero byte
    (offset 33) + 16 zero-padding bytes (offset 34-49).

    Confirmed response payload (HubCreateScheduleNotification.XlinkParser,
    identical shape to create_scene()'s): 1-byte errorCode + 2-byte
    little-endian schedule_id.

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "create_schedule:"
    _warn_experimental_cmd_code(lp, "create_schedule")
    _warn_experimental_transport_unconfirmed(lp, "create_schedule")
    if not (0 <= scene_id <= 0xFFFFFFFF):
        logger.error(f"{lp} Invalid scene_id: {scene_id} must be 0-4294967295")
        return None
    op = 0x92
    payload = (
        struct.pack("<I", scene_id)
        + bytes(26)
        + struct.pack("<H", 0)
        + struct.pack(">B", 1 if enabled else 0)
        + struct.pack(">B", 0)
        + bytes(16)
    )
    # See delete_scene() for why this is 8 and not 7: routing(7) +
    # op_prefix(1) + payload, and this hub-command family does emit the
    # op_prefix byte.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )

    response = await _await_xlink_notification(op, timeout=timeout)
    if response is None:
        logger.warning(
            f"{lp} No response received within {timeout}s - either this "
            f"notification channel doesn't ride the TCP relay cync-lan "
            f"intercepts (see create_scene()'s docstring), or the create "
            f"itself failed silently."
        )
        return None
    if len(response) < 3:
        logger.error(
            f"{lp} Malformed response (expected >=3 bytes, got {len(response)})"
        )
        return None
    error_code = response[0]
    schedule_id = struct.unpack_from("<H", response, 1)[0]
    if error_code != 0:
        logger.error(
            f"{lp} Hub reported errorCode={error_code} for scene_id={scene_id}"
        )
        return None
    logger.info(
        f"{lp} Created schedule -> schedule_id={schedule_id} (scene_id={scene_id})"
    )
    return schedule_id


async def add_automation(
    schedule_id: int,
    scene_id: int,
    day_mask: int,
    hour: int,
    minute: int,
    second: int = 0,
) -> None:
    """EXPERIMENTAL: sets a Schedule's actual trigger - which days it runs
    on, at what local time, and which Scene it fires. Must be called
    after create_schedule() has allocated a schedule_id; a schedule with
    no add_automation() call never fires (see create_schedule()'s
    docstring). No response is expected for this command (unlike
    create_scene()/create_schedule()) - confirmed via
    AddAutomationHubCommand.java extending UnitDeviceCommand, not
    StatusNotificationQueryCommand<T> like its two siblings.

    Confirmed via AddAutomationHubCommand.java (real op_code (byte)-107 =
    0x95, XlinkCommandCode.java): 11-byte WriteBuffer payload: scheduleId
    (2-byte LE) + sceneId (2-byte LE - the SAME underlying field
    execute_scene writes 1-byte-wide and toggle_automation writes
    4-byte-wide; yet another real app-code width inconsistency across
    this command family, not a bug here) + a day-of-week bitmask (1 byte:
    Sunday=bit0(0x01) through Saturday=bit6(0x40), OR'd together) + a
    4-byte little-endian time value + sceneId again (2-byte LE).

    The time value here only supports a FIXED local time-of-day - matches
    this feature's intended scope (time/day triggers only). The real
    app's own ScheduleTime.Local case computes
    LocalDateTime.toEpochSecond(UTC) against the schedule's actual
    calendar date, but the receiving side is confirmed to only care about
    the time-of-day component (day-of-week is already separately encoded
    via the bitmask byte) - so this implementation always uses the Unix
    epoch (1970-01-01 UTC) as the reference date, making the encoded
    value exactly `hour*3600 + minute*60 + second`. Sunrise/Sunset
    triggers use a completely different, offset-less encoding in the real
    app (fixed sentinel bytes -15/-16, sign-extended into the same 4-byte
    field - no configurable before/after offset found anywhere in this
    payload) - NOT implemented here, out of scope for a time/day-only
    feature.

    day_mask: 0-127 (7 bits, Sunday=bit0 through Saturday=bit6).

    cmd_ is PREDICTED via the length formula, not confirmed.
    """
    lp = "add_automation:"
    _warn_experimental_cmd_code(lp, "add_automation")
    _warn_experimental_transport_unconfirmed(lp, "add_automation")
    if not (0 <= schedule_id <= 0xFFFF):
        logger.error(f"{lp} Invalid schedule_id: {schedule_id} must be 0-65535")
        return
    if not (0 <= scene_id <= 0xFFFF):
        logger.error(f"{lp} Invalid scene_id: {scene_id} must be 0-65535")
        return
    if not (0 <= day_mask <= 0x7F):
        logger.error(f"{lp} Invalid day_mask: {day_mask} must be 0-127 (Sun..Sat bits)")
        return
    if not (0 <= hour <= 23):
        logger.error(f"{lp} Invalid hour: {hour} must be 0-23")
        return
    if not (0 <= minute <= 59):
        logger.error(f"{lp} Invalid minute: {minute} must be 0-59")
        return
    if not (0 <= second <= 59):
        logger.error(f"{lp} Invalid second: {second} must be 0-59")
        return
    op = 0x95
    time_value = hour * 3600 + minute * 60 + second
    payload = (
        struct.pack("<H", schedule_id)
        + struct.pack("<H", scene_id)
        + struct.pack(">B", day_mask)
        + struct.pack("<i", time_value)
        + struct.pack("<H", scene_id)
    )
    # cmd_code is the length of everything after the 8-byte header:
    # routing(7) + op_prefix(1, because repeat_op_code defaults True for this
    # hub-command family) + payload. This read `7 + len(payload)` - the
    # 0x8E-mesh-relay form, where the payload already carries its own inner
    # opcode array and no op_prefix byte is emitted. These hub commands are
    # not that family: their payload is bare (delete_scene's is just a u16),
    # so the op_code IS emitted and the length field was one byte short.
    cmd_, _hub_routing = _hub_envelope(payload)
    m_cb = ControlMessageCallback(msg_id=0x00, message=None, sent_at=0.0, callback=None)
    await broadcast_control_command(
        op, cmd_, 0x00, 0x00, payload, m_cb, lp, include_routing=_hub_routing
    )


class CyncDevice:
    """
    A class to represent a physical Cync device
    """

    lp = "CyncDevice:"
    id: int = None
    ip_address: str = None
    type: Optional[int] = None
    _supports_rgb: Optional[bool] = None
    _supports_temperature: Optional[bool] = None
    _is_light: Optional[bool] = None
    _is_switch: Optional[bool] = None
    _is_plug: Optional[bool] = None
    _is_fan_controller: Optional[bool] = None
    _is_hvac: Optional[bool] = None
    _mac: Optional[str] = None
    wifi_mac: Optional[str] = None
    hvac: Optional[dict] = None
    _online: bool = False
    metadata: Optional[DeviceTypeInfo] = None
    entities: Optional[Dict[int, EntityState]] = None
    last_valid_state_ts: float = 0
    # len(stale_voters): how many bridges called this device stale since its
    # last valid report.
    num_late_states: int = 0
    mqtt_metadata = None
    tcp_session: Optional["CyncTCPSession"] = None
    # Which TCP-connected device most recently relayed a status update for
    # THIS device - distinct from tcp_session above (this device's OWN
    # direct connection, only set for WiFi-capable devices that identify
    # themselves). A BTLE-mesh-only device (bt_only=True) has no
    # tcp_session of its own; its only presence signal is another
    # device's relayed mesh broadcast, so this is the one place that
    # records which WiFi hub is currently doing that relaying - set at
    # every status-update parse site (see _parse_83_device_state,
    # _handle_73_mesh_control, _process_73_mesh_info), read by the HA
    # integration's diagnostic "Connected via"/"IP address" entities.
    relay_source: Optional["CyncTCPSession"] = None

    def __init__(
        self,
        dev_id: int,
        dev_type: Optional[int] = None,
        name: Optional[str] = None,
        mac: Optional[str] = None,
        wifi_mac: Optional[str] = None,
        fw_version: Optional[str] = None,
        home_id: Optional[int] = None,
        hvac: Optional[dict] = None,
        entities: Optional[Dict[int, "EntityState"]] = None,
    ):
        self.control_bytes = bytes([0x00, 0x00])
        # IPs of the bridges that called this device stale since its last valid
        # report. See _count_stale_votes().
        self.stale_voters: Set[str] = set()
        if dev_id is None:
            raise ValueError("ID must be provided to constructor")
        self.id = dev_id
        self.entities: Optional[Dict[int, "EntityState"]] = entities
        self.type = dev_type
        self.metadata: DeviceTypeInfo = (
            device_type_map[self.type] if dev_type in device_type_map else None
        )
        self.home_id: Optional[int] = home_id
        self._mac = mac
        self.wifi_mac = wifi_mac
        self._version: Optional[str] = None
        self._version_str: Optional[str] = None
        self.version = fw_version
        if name is None:
            name = f"device_{dev_id}"
        self.name = name
        self.lp = f"{self.name}({dev_id}):"
        if hvac is not None:
            self.hvac = hvac
            self._is_hvac = True

    @property
    def hass_id(self):
        return f"{self.home_id}-{self.id}"

    @property
    def is_sol_lamp(self) -> bool:
        """Return True for older XLink Wi-Fi-direct devices (e.g. C by GE Sol, type 80).

        These devices require 0xD2 for brightness and 0xE2 (sub-cmd 0x05) for CCT,
        rather than the 0xF0 opcodes used by newer Cync mesh devices.
        """
        return classify.is_sol_lamp_info(self.metadata)

    @property
    def is_hvac(self) -> bool:
        if self._is_hvac is not None:
            return self._is_hvac
        if self.type is None:
            return False
        return (
            self.type in self.Capabilities["HEAT"]
            or self.type in self.Capabilities["COOL"]
            or self.type in self.DeviceTypes["THERMOSTAT"]
        )

    @is_hvac.setter
    def is_hvac(self, value: bool) -> None:
        if isinstance(value, bool):
            self._is_hvac = value

    @property
    def version(self) -> Optional[str]:
        return self._version

    @version.setter
    def version(self, value: Union[str, int]) -> None:
        if value is None:
            return
        if isinstance(value, int):
            self._version = value
        elif isinstance(value, str):
            if value == "":
                logger.debug(
                    f"{self.lp} in CyncDevice.version().setter, the firmwareVersion "
                    f"extracted from the cloud is an empty string!"
                )
            elif value.casefold() == "unknown":
                logger.debug(f"{self.lp} This is a sub-device")
            else:
                try:
                    _x = int(value.replace(".", "").replace("\0", "").strip())
                except ValueError as ve:
                    logger.exception(
                        f"{self.lp} Failed to convert firmware version to int: {ve}"
                    )
                else:
                    self._version = _x
                    self._version_str = value.strip()

    @property
    def version_str(self) -> Optional[str]:
        """Human-readable firmware version (e.g. "1.2.3"), as reported by the
        Cync cloud export. `version` collapses this to a bare int for legacy
        callers, discarding the dotted formatting."""
        if self._version_str:
            return self._version_str
        return str(self._version) if self._version is not None else None

    @property
    def mac(self) -> str:
        return str(self._mac) if self._mac is not None else None

    @mac.setter
    def mac(self, value: str) -> None:
        self._mac = str(value)

    @property
    def bt_only(self) -> bool:
        if self.wifi_mac == "00:01:02:03:04:05":
            return True
        if self.metadata:
            return self.metadata.protocol.TCP is False
        return False

    @property
    def has_wifi(self) -> bool:
        if self.metadata:
            return self.metadata.protocol.TCP
        return False

    @property
    def is_light(self):
        if self._is_light is not None:
            return self._is_light
        # classify.py holds the reasoning, including the dimmable-switch
        # carve-out and the user report behind it. It lived here and was
        # copied into cync_ble, where the two had to be kept in step by
        # hand; is_light survived that (all 157 types agreed), is_dimmable
        # did not.
        self._is_light = classify.is_light_info(self.metadata)
        return self._is_light

    @is_light.setter
    def is_light(self, value: bool) -> None:
        if isinstance(value, bool):
            self._is_light = value
        else:
            logger.error(
                f"{self.lp} is_light must be a boolean value, got {type(value)} instead"
            )

    @property
    def is_switch(self) -> bool:
        if self._is_switch is not None:
            return self._is_switch
        # "Plain binary switch, nothing else" - a dimmable switch routes to
        # the light platform and a fan controller to the fan platform, so
        # neither may also claim this one or the same physical device gets
        # two entities. See classify.is_switch_info.
        return classify.is_switch_info(self.metadata)

    @is_switch.setter
    def is_switch(self, value: bool) -> None:
        if isinstance(value, bool):
            self._is_switch = value
        else:
            logger.error(
                f"{self.lp} is_switch must be a boolean value, got {type(value)} instead"
            )

    @property
    def is_plug(self) -> bool:
        if self._is_plug is not None:
            return self._is_plug
        return classify.is_plug_info(self.metadata)

    @is_plug.setter
    def is_plug(self, value: bool) -> None:
        self._is_plug = value

    @property
    def has_multi_entities(self) -> bool:
        return len(self.entities) > 1

    @property
    def is_fan_controller(self):
        if self._is_fan_controller is not None:
            return self._is_fan_controller
        return classify.is_fan_controller_info(self.metadata)

    @is_fan_controller.setter
    def is_fan_controller(self, value: bool) -> None:
        self._is_fan_controller = value

    @property
    def has_motion_sensor(self) -> bool:
        """True for a standalone motion sensor (type SENSOR) as well as a light/switch
        with a built-in occupancy sensor (e.g. types 37/49/56) - unlike is_plug/
        is_fan_controller this isn't gated to one DeviceClassification, since it can
        apply as either a device's only capability or an addition to a light/switch.
        """
        if self.metadata and self.metadata.capabilities:
            return bool(self.metadata.capabilities.motion_sensor)
        return False

    @property
    def is_dimmable(self) -> bool:
        """Whether the hardware dims - a capability, not a category.

        This used to additionally require the type be classified LIGHT,
        which made it disagree with cync_ble's copy on 13 of 157 types (all
        the dimmable switches) and left `is_dimmable and not is_light`
        unsatisfiable for every device in the map. See
        classify.is_dimmable_info, and use `is_dimmer_switch` for what that
        idiom was reaching for.
        """
        return classify.is_dimmable_info(self.metadata)

    @property
    def is_dimmer_switch(self) -> bool:
        """A switch product that dims, as opposed to a dimmable bulb."""
        return classify.is_dimmer_switch_info(self.metadata)

    @property
    def supports_rgb(self) -> bool:
        if self._supports_rgb is not None:
            return self._supports_rgb
        return classify.supports_rgb_info(self.metadata)

    @supports_rgb.setter
    def supports_rgb(self, value: bool) -> None:
        self._supports_rgb = value

    @property
    def supports_temperature(self) -> bool:
        if self._supports_temperature is not None:
            return self._supports_temperature
        return classify.supports_temperature_info(self.metadata)

    @supports_temperature.setter
    def supports_temperature(self, value: bool) -> None:
        self._supports_temperature = value

    @property
    def online(self):
        return self._online

    @online.setter
    def online(self, value: bool):
        if not isinstance(value, bool):
            raise TypeError(f"Online status must be a boolean, got: {type(value)}")
        if value != self._online:
            self._online = value
            g.tasks.append(
                asyncio.get_running_loop().create_task(
                    g.mqtt_client.pub_online(self.id, value)
                )
            )

    @property
    def state(self):
        # Lazy evaluation: Only runs next() if get(0) returns None.
        # The 'None' inside next() prevents StopIteration crashes.
        ep = self.entities.get(0) or next(iter(self.entities.values()), None)
        if not ep:
            return 0
        # Note: using ep.power based on your new EndpointState class
        return ep.power

    @state.setter
    def state(self, value: Union[int, bool, str]):
        """
        Set the state of the device.
        Accepts int, bool, or str. 0, 'f', 'false', 'off', 'no', 'n' are off. 1, 't', 'true', 'on', 'yes', 'y' are on.
        """
        _t = (1, "t", "true", "on", "yes", "y")
        _f = (0, "f", "false", "off", "no", "n")
        if isinstance(value, str):
            value = value.casefold()
        elif isinstance(value, (bool, float)):
            value = int(value)
        elif isinstance(value, int):
            # Sol and some devices report state as 0-100 instead of 0/1
            # Treat any non-zero int as ON
            value = 1 if value > 0 else 0
        else:
            raise TypeError(f"Invalid type for state: {type(value)}")

        if value in _t:
            value = 1
        elif value in _f:
            value = 0
        else:
            raise ValueError(f"Invalid value for state: {value}")

        ep = self.entities.get(0) or next(iter(self.entities.values()), None)
        if not ep:
            logger.error(f"{self.lp} Cannot set state, self.endpoints is empty!")
            return

        if value != ep.power:
            ep.power = value

    @property
    def brightness(self):
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return ep.brightness

    @brightness.setter
    def brightness(self, value: int):
        if value < 0 or value > 255:
            raise ValueError(f"Brightness must be between 0 and 255, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != ep.brightness:
            ep.brightness = value

    @property
    def temperature(self):
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return ep.temperature

    @temperature.setter
    def temperature(self, value: int):
        if value < 0 or value > 255:
            raise ValueError(f"Temperature must be between 0 and 255, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != ep.temperature:
            ep.temperature = value

    @property
    def red(self):
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return ep.red

    @red.setter
    def red(self, value: int):
        if value < 0 or value > 255:
            raise ValueError(f"Red must be between 0 and 255, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != ep.red:
            ep.red = value

    @property
    def green(self):
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return ep.green

    @green.setter
    def green(self, value: int):
        if value < 0 or value > 255:
            raise ValueError(f"Green must be between 0 and 255, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != ep.green:
            ep.green = value

    @property
    def blue(self):
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return ep.blue

    @blue.setter
    def blue(self, value: int):
        if value < 0 or value > 255:
            raise ValueError(f"Blue must be between 0 and 255, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != ep.blue:
            ep.blue = value

    @property
    def rgb(self):
        """Return the RGB color as a list"""
        ep = self.entities.get(0, next(iter(self.entities.values())))
        return [ep.red, ep.green, ep.blue]

    @rgb.setter
    def rgb(self, value: List[int]):
        if len(value) != 3:
            raise ValueError(f"RGB value must be a list of 3 integers, got: {value}")
        ep = self.entities.get(0, next(iter(self.entities.values())))
        if value != [ep.red, ep.green, ep.blue]:
            ep.red, ep.green, ep.blue = value

    def __repr__(self):
        return f"<CyncDevice: {self.id}>"

    def __str__(self):
        return f"CyncDevice:{self.id}:"

    def _count_stale_votes(self) -> Tuple[bool, str]:
        """Whether enough bridges report this device stale to call it offline,
        plus the tally for the log.

        It takes a strict majority of the bridges connected right now; a lone
        bridge decides alone. Not all of them: a bridge only reports devices
        it has heard from, so one that never mentions a dead bulb would keep
        it online for good. Votes are per bridge rather than per report, so
        one bridge repeating itself cannot outvote the others.
        """
        live = {s.ip_address for s in g.ncync_server.get_dev_tcp_pool_sync()}
        votes = len(self.stale_voters & live)
        quorum = len(live) // 2 + 1
        return (
            votes >= quorum,
            f"stale votes {votes}, needs {quorum} of {len(live)} bridges",
        )

    def revote_stale(self) -> bool:
        """Count the existing votes again, after the pool shrank. Returns True
        if that marked the device offline. See nCyncServer.revote_offline()."""
        if not self.stale_voters or not self.online:
            return False
        passes, tally = self._count_stale_votes()
        if not passes:
            return False
        self.online = False
        logger.warning(f"{self.lp} marked OFFLINE after a bridge left ({tally})")
        return True

    async def handle_entity_update(
        self,
        e_state: EntityState,
        from_pkt: Optional[str] = None,
        bridge: Optional["CyncTCPSession"] = None,
    ) -> bool:
        """Extracted status packet parsing, handles MQTT publishing and device state changes.

        bridge: the session that relayed this report, i.e. whose vote it is
        when the report is stale. Defaults to relay_source.
        """
        ts = time.time()
        is_recent = bool(e_state.recently_seen)
        sub_fmt_str = (
            " '{}' ({})".format(e_state.name, e_state.sub_id)
            if e_state.sub_id > 0
            else ""
        )
        if not is_recent:
            if self.metadata is not None:
                if not self.metadata.supported:
                    return False

            logger.debug(
                f"{self.lp}{sub_fmt_str} seems to have STALE data (no BT mesh activity)"
            )
            voter = bridge or self.relay_source
            if voter is not None:
                self.stale_voters.add(voter.ip_address)
            self.num_late_states = len(self.stale_voters)
            passes, tally = self._count_stale_votes()
            if passes:
                if self.online:
                    self.online = False
                    logger.warning(f"{self.lp}{sub_fmt_str} marked OFFLINE ({tally})")
                else:
                    logger.debug(f"{self.lp}{sub_fmt_str} is still OFFLINE ({tally})")
                return True
            logger.debug(f"{self.lp}{sub_fmt_str} not marked offline yet ({tally})")
            return False

        if not self.online:
            logger.info(
                f"{self.lp}{" '{}' ({})".format(e_state.name, e_state.sub_id) if e_state.sub_id > 0 else ''} "
                f"is marked ONLINE."
            )
            self.online = True
        # valid states are used to gauge CyncLAN health, if no valid states are received within a configured time limit
        # the bridge device 'Should restart?' sensor will be turned on. Trying to catch an edge case where CyncLAN stalls
        g.last_valid_state_ts = self.last_valid_state_ts = ts
        self.stale_voters.clear()
        self.num_late_states = 0
        self.entities[e_state.sub_id] = e_state
        g.ncync_server.node_devices[self.id] = self
        return await g.mqtt_client.parse_entity_state(e_state, from_pkt=from_pkt)

    async def handle_motion_update(
        self, motion: bool, from_pkt: Optional[str] = None
    ) -> bool:
        """Publish a motion-sensor trigger state.

        Deliberately does NOT route through handle_entity_update: that function's
        recently_seen handling means "is this update fresh" (marks the device
        offline after enough stale reports), but for a motion-sensor-capable device
        the same bit position instead means "is motion currently detected" - treating
        the two the same would misinterpret every "motion cleared" event as the
        device going offline.
        """
        if not self.online:
            logger.info(f"{self.lp} is marked ONLINE.")
            self.online = True
        g.ncync_server.node_devices[self.id] = self
        return await g.mqtt_client.publish_motion_state(self, motion, from_pkt=from_pkt)

    def get_ctrl_msg_id_bytes(self):
        """
        Control packets need a number that gets incremented, it is used as a type of msg ID and
        in calculating the checksum. Result is mod 256 in order to keep it within 0-255.
        """
        id_byte, rollover_byte = self.control_bytes
        id_byte += 1
        if id_byte > 255:
            id_byte = id_byte % 256
            rollover_byte += 1

        self.control_bytes = [id_byte, rollover_byte]
        # logger.debug(f"{lp} new data: ctrl_byte={id_byte} rollover_byte={rollover_byte} // {self.control_bytes=}")
        return self.control_bytes

    async def send_command(
        self,
        op: int,
        cmd_: int,
        sub_id: int,
        payload: bytes,
        m_cb: ControlMessageCallback,
        lp: str,
        repeat_op_code: bool = True,
    ):
        """Thin wrapper around the module-level broadcast_control_command(),
        always targeting this device's own id. See that function for the
        real implementation - factored out so commands with no specific
        device target (e.g. a home-wide scene activation) can use the same
        broadcast path without needing a CyncDevice instance to be `self`.
        """
        await broadcast_control_command(
            op, cmd_, self.id, sub_id, payload, m_cb, lp, repeat_op_code=repeat_op_code
        )

    async def set_fan_percentage(self, perc: int) -> bool:
        """
            Translate a preset fan speed into a Cync brightness value and send it to the device.
        :param perc:
        :return:
        """
        lp = f"{self.lp}set_fan_perc:"
        if not self.is_fan_controller:
            logger.warning(
                f"{lp} Device '{self.name}' ({self.id}) is not a fan controller, cannot set fan percent"
            )
            return False
        try:
            await self.set_brightness(
                perc, callback=partial(g.mqtt_client.update_fan_percent, self, perc)
            )
        except asyncio.CancelledError as ce:
            raise ce
        except Exception as e:
            logger.debug(f"{self.lp} Exception occurred while setting fan percent: {e}")
            return False
        else:
            return True

    async def set_fan_speed(self, speed: FanSpeed) -> bool:
        """
            Translate a preset fan speed into a Cync brightness value and send it to the device.
        :param speed:
        :return:
        """
        lp = f"{self.lp}set_fan_speed:"
        if not self.is_fan_controller:
            logger.warning(
                f"{lp} Device '{self.name}' ({self.id}) is not a fan controller, cannot set fan speed."
            )
            return False
        try:
            await self.set_brightness(
                speed.to_perc(),
                callback=partial(g.mqtt_client.update_fan_speed, self, speed),
            )
        except asyncio.CancelledError as ce:
            raise ce
        except Exception as e:
            logger.debug(f"{self.lp} Exception occurred while setting fan speed: {e}")
            return False
        else:
            return True

    async def set_power(self, state: int, sub_id: Optional[int] = None):
        lp = f"{self.lp}set_power:"
        if state not in (0, 1):
            logger.error(f"{lp} Invalid state! must be 0 or 1")
            return

        op = 0xD0
        cmd_ = 0x0D
        _sub_id = sub_id if sub_id is not None else 0x00
        payload = struct.pack(">BBBBB", 0x11, 0x02, state, 0x00, 0x00)
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            callback=partial(g.mqtt_client.update_entity_power, self, state, _sub_id),
        )
        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def set_brightness(
        self, bri: int, sub_id: Optional[int] = None, callback=None
    ):
        lp = f"{self.lp}set_brightness:"
        if not (0 <= bri <= 100):
            logger.error(f"{lp} Invalid brightness: {bri} must be 0-100")
            return

        op = 0xD2 if self.is_sol_lamp else 0xF0
        cmd_ = 0x10
        _sub_id = sub_id if sub_id is not None else 0x00

        # Payload: 0x11 (command), 0x02, 0x01, brightness, padding
        if self.is_sol_lamp:
            payload = struct.pack(">BBBBB", 0x11, 0x02, bri, 0x00, 0x00)
        else:
            # 8 bytes, all unsigned chars
            payload = struct.pack(
                ">BBBBBBBB", 0x11, 0x02, 0x01, bri, 0xFF, 0xFF, 0xFF, 0xFF
            )
        if callback is None:
            callback = partial(g.mqtt_client.update_brightness, self, bri)
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            callback=callback,
        )

        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def set_fine_brightness(
        self, bri: int, fade_ms: int, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: sub-percent brightness with a fade/transition time,
        via 0xE2 sub-command 0x08 (SetFineBrightnessCommand, confirmed
        payload shape) - unlike set_brightness(), which has no fade concept.

        cmd_ (0x0F) is PREDICTED, not confirmed against a real packet
        capture - via the length formula in docs/mesh_opcodes.md's "TCP
        relay envelope research" (validated 3/3 against already-confirmed
        production commands, but the source class it's derived from is
        itself flagged @Deprecated in the decompiled app). See
        _warn_experimental_cmd_code.
        """
        lp = f"{self.lp}set_fine_brightness:"
        _warn_experimental_cmd_code(lp, "set_fine_brightness")
        if not (0 <= bri <= 100):
            logger.error(f"{lp} Invalid brightness: {bri} must be 0-100")
            return

        op = 0xE2
        cmd_ = 0x0F
        _sub_id = sub_id if sub_id is not None else 0x00
        fade_ms = max(0, min(65535, fade_ms))
        # Payload: 0x11, 0x02, 0x08, brightness*10 (u16 BE, tenths of a
        # percent), fade_ms (u16 BE) - 7 bytes.
        payload = struct.pack(">BBB", 0x11, 0x02, 0x08) + struct.pack(
            ">HH", round(bri * 10), fade_ms
        )
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            callback=partial(g.mqtt_client.update_brightness, self, bri),
        )
        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def set_temperature(self, temp: int, sub_id: Optional[int] = None):
        lp = f"{self.lp}set_temperature:"
        if temp < 0 or (temp > 100 and temp not in (129, 254)):
            logger.error(f"{lp} Invalid temperature! must be 0-100")
            return

        op = 0xE2 if self.is_sol_lamp else 0xF0
        cmd_ = 0x10
        # cmd_ = 0x0D works for all commands to the dual outlet plug
        _sub_id = sub_id if sub_id is not None else 0x00

        if self.is_sol_lamp:
            # Payload: 0x11, 0x02, 0x05, temp, 0x00 (5 bytes)
            payload = struct.pack(">BBBBB", 0x11, 0x02, 0x05, temp, 0x00)
        else:
            # Payload: 0x11, 0x02, 0x01, 0xFF, temp, 0x00, 0x00, 0x00 (8 bytes)
            payload = struct.pack(
                ">BBBBBBBB", 0x11, 0x02, 0x01, 0xFF, temp, 0x00, 0x00, 0x00
            )
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            callback=partial(g.mqtt_client.update_temperature, self, temp),
        )
        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def set_rgb(
        self, red: int, green: int, blue: int, sub_id: Optional[int] = None
    ):
        lp = f"{self.lp}set_rgb:"
        if not (0 <= red <= 255) or not (0 <= green <= 255) or not (0 <= blue <= 255):
            logger.error(f"{lp} Invalid RGB value! channels must be 0-255")
            return

        op = 0xF0
        cmd_ = 0x10
        _sub_id = sub_id if sub_id is not None else 0x00

        # Payload: 0x11, 0x02, 0x01, 0xFF, 0xFE, red, green, blue (8 bytes)
        payload = struct.pack(
            ">BBBBBBBB", 0x11, 0x02, 0x01, 0xFF, 0xFE, red, green, blue
        )
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            callback=partial(g.mqtt_client.update_rgb, self, (red, green, blue)),
        )
        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def _send_light_run_mode(
        self, mode_code: int, index: int, nonce: int, sub_id: Optional[int] = None
    ) -> None:
        """Shared sender for the 0xE2 sub-0x07 "light-run-mode" command
        family: [modeCode, index, nonce]. modeCode selects Static(0x00)/
        LightShow(0x01)/MusicShow(0x02)/Reveal(0x03)/MultiColor(0x04) - see
        docs/mesh_opcodes.md. `nonce` is confirmed genuinely random and
        unvalidated by the receiving device (SetLightRunModeCommand.java
        writes Random.nextInt() there on every real send) - callers may
        safely pass a constant.
        """
        lp = f"{self.lp}set_light_effect:"
        op = 0xE2
        cmd_ = 0x0E
        _sub_id = sub_id if sub_id is not None else 0x00
        payload = struct.pack(">BBBBBB", 0x11, 0x02, 0x07, mode_code, index, nonce)
        m_cb = ControlMessageCallback(
            msg_id=0x00,
            message=None,
            sent_at=0.0,
            # set to black to make it standout
            callback=partial(g.mqtt_client.update_rgb, self, (0, 0, 0)),
        )
        await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)

    async def set_lightshow(self, show: str, sub_id: Optional[int] = None):
        """LightShow-only (modeCode 0x01) factory presets. Kept for
        backward compatibility - see set_light_effect() for the more
        general command covering all of Static/LightShow/MusicShow/
        Reveal/MultiColor via LIGHT_RUN_MODE_EFFECTS."""
        lp = f"{self.lp}set_lightshow:"
        show = show.casefold()
        if show not in FACTORY_EFFECTS_BYTES:
            logger.error(f"{lp} Invalid effect: {show}")
            return
        index, nonce = FACTORY_EFFECTS_BYTES[show]
        await self._send_light_run_mode(0x01, index, nonce, sub_id)

    async def set_light_effect(self, effect: str, sub_id: Optional[int] = None):
        """The general light-run-mode command: any preset across Static/
        LightShow/MusicShow/Reveal/MultiColor (LIGHT_RUN_MODE_EFFECTS,
        src/cync_lan/const.py) rather than just the LightShow-only presets
        set_lightshow() supports.

        **Reveal has a second, real code path that is deliberately not wired
        in.** The app's colour-tab picker reaches the same effect through the
        everyday `SetComboCommand` (op `0xF0`) with a two-byte colour-type
        sentinel `[0xFF, 0xF0]`, where CCT and RGB use four
        (`SetComboCommand.java:816-818`). It is not implemented here, and the
        reason is not just redundancy: `SetComboCommand` explicitly refuses
        `RevealColor` for hub-relayed devices ("RevealColor is not supported
        by hubs"), so it is the strictly less capable of the two routes to an
        identical end-user result. `set_light_effect("reveal")` - modeCode
        `0x03`, the app's own dedicated Reveal button - has no such
        restriction. Recorded here so the second path does not look like an
        oversight to whoever finds it in the decompile next."""
        lp = f"{self.lp}set_light_effect:"
        effect = effect.casefold()
        if effect not in LIGHT_RUN_MODE_EFFECTS:
            logger.error(f"{lp} Invalid effect: {effect}")
            return
        mode_code, index, nonce = LIGHT_RUN_MODE_EFFECTS[effect]
        await self._send_light_run_mode(mode_code, index, nonce, sub_id)

    async def identify(self, on: bool = True, sub_id: Optional[int] = None) -> None:
        """Make this device announce itself physically, so you can tell which
        bulb or switch an entity actually is.

        **Confirmed on real hardware** - tested on an outlet, which makes this
        the second confirmed member of the `0x8E` mesh-relay family after
        `set_indicator_led` (a switch). Two different sub-codes on two device
        classes through the same dispatch is evidence about the envelope rather
        than about either command, which was the open question for the whole
        family. See docs/hardware_verification.md.

        Confirmed via IdentifyDeviceCommand.java: opcode array
        `{0xF7,0x11,0x02,0x03}` plus a single byte - 1 to start, 2 to stop -
        dispatched through the same
        XlinkCommandDelegate.DefaultImpls.c()->h() path (real outer op_code
        0x8E, no repeated op byte) as set_indicator_led - the other
        confirmed member of this family.

        The device keeps announcing until told to stop; call with on=False
        to end it.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}identify:"
        _warn_experimental_cmd_code(lp, "identify")
        _sub_id = sub_id if sub_id is not None else 0x00
        payload = struct.pack(">BBBBB", 0xF7, 0x11, 0x02, 0x03, 1 if on else 2)
        cmd_ = 7 + len(payload)
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            0x8E, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_dimmer_led_mode(
        self, mode: int, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: how a dimmer switch's LED level bar behaves.

        Confirmed via SetDimmingLedsIndicatorModeCommand.java: opcode array
        `{0xF7,0x11,0x02,0x62}` plus one enum byte. Only two values exist in
        DimmingLedsIndicatorMode.java - BRIEFLY_DISPLAY (1) and ALWAYS_ON
        (2); there is no "off" value, so this cannot disable the bar.

        Distinct from set_indicator_led (0xF7/0x06), which is the small
        status LED on a switch. This is the row of level LEDs on a dimmer.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}set_dimmer_led_mode:"
        _warn_experimental_cmd_code(lp, "set_dimmer_led_mode")
        if mode not in (DIMMER_LED_BRIEFLY_DISPLAY, DIMMER_LED_ALWAYS_ON):
            logger.error(
                f"{lp} mode must be {DIMMER_LED_BRIEFLY_DISPLAY} (briefly display) "
                f"or {DIMMER_LED_ALWAYS_ON} (always on), got {mode}"
            )
            return
        _sub_id = sub_id if sub_id is not None else 0x00
        payload = struct.pack(">BBBBB", 0xF7, 0x11, 0x02, 0x62, mode)
        cmd_ = 7 + len(payload)
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            0x8E, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_dimmer_led_brightness(
        self, level: int, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: brightness of a dimmer switch's LED level bar.

        The real app does this in two steps, and so does this: a Preview
        carrying the level, then a Save to commit it. Confirmed via
        SetDimmingLedsIndicatorBrightnessCommand.java - opcode array
        `{0xF7,0x11,0x02,0x63}` then:

            Preview(1) -> [0x01, 0xF0, level]
            Save(2)    -> [0x02]
            ExitPreview(3) -> [0x03]   (cancel, not used here)

        Only Preview carries a level; Save and ExitPreview are bare. That is
        why setting a brightness is two packets rather than one - a single
        Save would commit whatever the device was already previewing.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}set_dimmer_led_brightness:"
        _warn_experimental_cmd_code(lp, "set_dimmer_led_brightness")
        if not (0 <= level <= 100):
            logger.error(f"{lp} level must be 0-100, got {level}")
            return
        _sub_id = sub_id if sub_id is not None else 0x00

        for payload in (
            struct.pack(
                ">BBBBBBB",
                0xF7,
                0x11,
                0x02,
                0x63,
                DIMMER_LED_ACTION_PREVIEW,
                0xF0,
                level,
            ),
            struct.pack(">BBBBB", 0xF7, 0x11, 0x02, 0x63, DIMMER_LED_ACTION_SAVE),
        ):
            m_cb = ControlMessageCallback(
                msg_id=0x00, message=None, sent_at=0.0, callback=None
            )
            await self.send_command(
                0x8E, 7 + len(payload), _sub_id, payload, m_cb, lp, repeat_op_code=False
            )

    async def set_multicolor_gradient_mode(
        self, enabled: bool, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: toggles gradient mode for a custom MultiColor
        scheme (per-segment RGB programming for segmented/dynamic light
        strips - a separate feature from the factory show/scheme presets
        set_light_effect() covers). This is one of 3 confirmed wire
        primitives for programming a custom scheme -
        set_multicolor_segment_count()/set_multicolor_segments() are the
        other two. cync-lan does NOT orchestrate the full multi-send
        sequence a real custom scheme needs (what order the real app
        sends these in, and any timing between them, was not traced from
        the decompiled source) - only the 3 confirmed primitives are
        exposed here; call them yourself.

        Confirmed via SetMultiColorSegmentsCommand.java
        (Data.GradientMode.mo14104a()): opcode array
        `{0xF7,0x11,0x02,0x4E}` (misread-as-op-code - real op is the same
        `0x8E` "mesh-relay" substitution as add_to_scene/
        set_indicator_led/etc, dispatched via the identical
        XlinkCommandDelegate.DefaultImpls.c()->h() path) + sub-payload
        `[0x00, enabled (1-byte bool)]` = 6 bytes total.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}set_multicolor_gradient_mode:"
        _warn_experimental_cmd_code(lp, "set_multicolor_gradient_mode")
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        payload = struct.pack(">BBBB", 0xF7, 0x11, 0x02, 0x4E) + struct.pack(
            ">BB", 0x00, 1 if enabled else 0
        )
        cmd_ = 7 + len(payload)
        await self.send_command(
            0x8E, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_multicolor_segment_count(
        self, count: int, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: sets the total logical segment count for a
        custom MultiColor scheme - see set_multicolor_gradient_mode()'s
        docstring for the overall multi-send-sequence caveat this shares.

        Confirmed via SetMultiColorSegmentsCommand.java
        (Data.SegmentCount.mo14104a()): opcode array
        `{0xF7,0x11,0x02,0x4E}` + sub-payload `[0xFF, count (1 byte)]` = 6
        bytes total.

        count: 0-255 (1-byte field) - no narrower bound confirmed; the
        real app's own MAX_SEGMENT_COUNT constant's compiled value wasn't
        visible in the decompiled source, only its name.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}set_multicolor_segment_count:"
        _warn_experimental_cmd_code(lp, "set_multicolor_segment_count")
        if not (0 <= count <= 0xFF):
            logger.error(f"{lp} Invalid count: {count} must be 0-255")
            return
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        payload = struct.pack(">BBBB", 0xF7, 0x11, 0x02, 0x4E) + struct.pack(
            ">BB", 0xFF, count
        )
        cmd_ = 7 + len(payload)
        await self.send_command(
            0x8E, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_multicolor_segments(
        self,
        segments: List[Tuple[Optional[int], Optional[Tuple[int, int, int]]]],
        sub_id: Optional[int] = None,
    ) -> None:
        """EXPERIMENTAL: sets up to 2 segments' position+RGB color in one
        send, for a custom MultiColor scheme - see
        set_multicolor_gradient_mode()'s docstring for the overall
        multi-send-sequence caveat this shares. For more than 2 segments
        total, the CALLER must chunk into groups of <= 2 and call this
        repeatedly - ordering/timing requirements across multiple calls
        were not traced from the decompiled source and are NOT confirmed.

        Confirmed via SetMultiColorSegmentsCommand.java
        (Data.SegmentData.mo14104a()) and MultiColorSegmentData.java/
        MultiColorSegmentDataKt.m14270a(): opcode array
        `{0xF7,0x11,0x02,0x4E}` + a fixed leading byte (always `1` in the
        real app - hardcoded in `SegmentData`'s own constructor, not
        itself configurable there) + up to 2 segment blocks, each
        `[position, R, G, B]` (4 bytes) - unset trailing slots (fewer
        than 2 segments given) are padded with 4 bytes of 0xFF.

        Per segment, position and color are INDEPENDENTLY nullable -
        confirmed directly from `MultiColorSegmentData`'s own two
        separately-nullable fields (`Integer`/`RgbColor`, both
        `@Nullable`), not assumed to be all-or-nothing together:
        position is 1-120 (`SegmentData`'s own bounds check divides
        against a literal `120`, not inferred) or `None` for the 0xFF
        "unset position" sentinel; color is `None` for "no color"
        (written as `0,0,0`, per `MultiColorSegmentData`'s own null
        branch), otherwise `(r, g, b)` each 0-255.

        segments: 1 or 2 `(position, rgb)` tuples, `rgb` itself either
        `None` or an `(r, g, b)` tuple.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}set_multicolor_segments:"
        _warn_experimental_cmd_code(lp, "set_multicolor_segments")
        if not (1 <= len(segments) <= 2):
            logger.error(
                f"{lp} Invalid segments: must be 1 or 2 tuples, got {len(segments)}"
            )
            return
        slot_bytes = b""
        for position, rgb in segments:
            if position is not None and not (1 <= position <= 120):
                logger.error(f"{lp} Invalid position: {position} must be 1-120 or None")
                return
            if rgb is not None:
                r, g, b = rgb
                if not all(0 <= c <= 255 for c in (r, g, b)):
                    logger.error(
                        f"{lp} Invalid color: {rgb}, each channel must be 0-255"
                    )
                    return
            else:
                r = g = b = 0
            pos_byte = position if position is not None else 0xFF
            slot_bytes += struct.pack(">BBBB", pos_byte, r, g, b)
        slot_bytes += b"\xff\xff\xff\xff" * (2 - len(segments))
        payload = (
            struct.pack(">BBBB", 0xF7, 0x11, 0x02, 0x4E)
            + struct.pack(">B", 1)
            + slot_bytes
        )
        cmd_ = 7 + len(payload)
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            0x8E, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_group_membership(
        self,
        group_id: int,
        member: bool,
        reach_flag: int = 0x00,
        sub_id: Optional[int] = None,
    ) -> None:
        """EXPERIMENTAL: adds/removes THIS device to/from a group's mesh
        pub/sub address - group MEMBERSHIP management, not group control
        (see module-level set_group_power() for controlling an existing
        group's state/power).

        Confirmed via ControlDeviceGroupCommand.java (decompiled app,
        base class for AddDeviceGroupCommand/RemoveDeviceGroupCommand):
        op_code array `{-41,17,2}` = `{0xD7,0x11,0x02}` (`:120`). Payload
        (`x()` lines 190-214): action byte (ADD=1/REMOVE=0) + 2-byte
        little-endian group address + a GroupReachFlag byte (RX=0x87 for
        receive-only reachability, RXTX=0x00 for normal full participation
        - defaults to RXTX, matching how every other already-wired command
        in this file addresses devices).

        **UPDATE, corrected after follow-up research**: the command is
        genuinely dual-path, branching on
        `xlinkCommandDelegate.getDeviceType().getProductType().f31219d`
        (`ControlDeviceGroupCommand.java:192`) - confirmed this flag means
        "is this device's ProductType Sol or C-Reach" (an "is this a Hub
        product" flag in the SDK's own terms, `ProductType.java:195-199`),
        NOT a generic hub-relay/BLE-vs-WiFi distinction as first assumed.
        cync-lan already tracks the exact same distinction via
        `is_sol_lamp` (`metadata.opcodes.sol_lamp`, currently true only for
        device type 80). The ORIGINAL version of this method always took
        the `is_sol_lamp=True` branch (real `op=0xD7` via the trustworthy
        `XlinkCommandDelegate.f()`/`mo14054f()` envelope) - correct only
        for that rare product family. For every other real device
        (`is_sol_lamp=False`, virtually all real Cync hardware), the SDK
        instead routes through `h()`/`mo14056h` - the same `0x8E`
        "mesh-relay" substitution bug as set_indicator_led/
        set_motion_sensor_settings/etc. - meaning the embedded `0xD7` is
        actually just the payload's own leading discriminator byte, not
        the real outer op. See docs/mesh_opcodes.md's "Groups control"
        section.

        cmd_ is PREDICTED via the length formula in both branches (see
        docs/mesh_opcodes.md's "TCP relay envelope research") - not itself
        confirmed against a live capture, unlike the op_code/dispatch
        method. Unlike set_group_power, this targets an individual
        device's own address (self.id) - the payload's 2-byte group
        address is data, not the addressing field; it's the app telling
        one specific device "start/stop listening on this group's pub/sub
        address," not a broadcast to the group.

        group_id: 32768-65535 (cync-lan's own group-address range, same
        range as set_group_power's group_id).
        member: True to add this device to the group, False to remove it.
        reach_flag: 0x00 (RXTX, default) or 0x87 (RX-only).
        """
        lp = f"{self.lp}set_group_membership:"
        _warn_experimental_cmd_code(lp, "set_group_membership")
        if not (32768 <= group_id <= 65535):
            logger.error(f"{lp} Invalid group_id: {group_id} must be 32768-65535")
            return
        if reach_flag not in (0x00, 0x87):
            logger.error(f"{lp} Invalid reach_flag: {reach_flag} must be 0x00 or 0x87")
            return
        _sub_id = sub_id if sub_id is not None else 0x00
        action = 1 if member else 0
        group_bytes = struct.pack("<H", group_id)
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        if self.is_sol_lamp:
            # Confirmed real op_code, trustworthy f()/mo14054f envelope -
            # the SDK's own "is this device a Hub product" flag is true.
            op = 0xD7
            cmd_ = 0x0E
            payload = (
                struct.pack(">BBB", 0x11, 0x02, action)
                + group_bytes
                + struct.pack(">B", reach_flag)
            )
            await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)
        else:
            # Common case: same 0x8E-relay substitution bug as
            # set_indicator_led/set_motion_sensor_settings/etc. - 0xD7
            # moves from "outer op" to "payload's leading discriminator
            # byte", mirroring execute_scene's established pattern.
            op = 0x8E
            payload = (
                struct.pack(">B", 0xD7)
                + struct.pack(">BBB", 0x11, 0x02, action)
                + group_bytes
                + struct.pack(">B", reach_flag)
            )
            cmd_ = 7 + len(payload)
            await self.send_command(
                op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
            )

    async def add_to_scene(
        self,
        scene_id: int,
        cct: Optional[int] = None,
        rgb: Optional[Tuple[int, int, int]] = None,
        fade: int = 0xFF,
        sub_id: Optional[int] = None,
    ) -> None:
        """EXPERIMENTAL: adds/updates THIS device's captured state within
        an existing scene (by scene_id, from module-level create_scene()).
        Call once per device you want the scene to control.

        Confirmed via AddDeviceSceneCommand.java's non-hub-routed path -
        the common case, gated the same way as set_group_membership()'s
        `is_sol_lamp` branch (this command uses the identical
        `getProductType().f31219d` "is this a Hub product" flag). The rare
        Sol/C-Reach path uses a structurally DIFFERENT WriteBuffer/
        FrameCode payload with a real MeshAddress target, not just a
        different op_code/discriminator swap like set_group_membership's
        two branches - not implemented here (logs an error instead of
        guessing at an unconfirmed format).

        Payload (non-hub-routed, m14018x()/Companion.m14019a()):
        `[0xEE,0x11,0x02]` (misread-as-op-code discriminator - real op is
        the same `0x8E` mesh-relay substitution as set_indicator_led/
        set_motion_sensor_settings/etc.) + actionType (1 byte, always 1 =
        "ADD_ACTION"/regular here - the 17="Show" variant used for
        LightShow/MusicShow/MultiColor scene actions is not implemented)
        + sceneId (1 byte - this command truncates to 1 byte, unlike
        delete_scene's 2-byte/toggle_automation's 4-byte sceneId fields,
        yet another real width inconsistency confirmed directly from
        AddDeviceSceneCommand.java, not assumed) + mode (1 byte, always 0
        = "regular/static color" here) + param (1 byte, always 0 for
        non-Show actions) + colorType (1 byte: CCT percentage 0-100, or
        0xFE for RGB) + R/G/B (3 bytes, 0 unless RGB) + fade (1 byte,
        ScheduleFade enum - NO_FADE=0xFF default) + a fixed trailing 0xFF
        byte = 13 bytes total.

        KNOWN LIMITATION, confirmed by tracing the wire format rather than
        assumed: this action shape has NO brightness field anywhere in
        it - only a CCT-or-RGB color. A Cync Scene captured this way
        always implies "device on, at whatever brightness it was last
        set to," not a specific captured brightness level. This is a real
        property of the wire format as traced, not an oversight in this
        implementation. Device-off states within a scene were not traced/
        confirmed and are not supported here.

        Exactly one of cct/rgb must be given.

        cmd_ is PREDICTED via the length formula, not confirmed.
        """
        lp = f"{self.lp}add_to_scene:"
        _warn_experimental_cmd_code(lp, "add_to_scene")
        _warn_experimental_transport_unconfirmed(lp, "add_to_scene")
        if self.is_sol_lamp:
            logger.error(
                f"{lp} Not implemented for this device's product family "
                f"(Sol/C-Reach 'Hub product' devices use a structurally "
                f"different payload - see docstring)."
            )
            return
        if not (0 <= scene_id <= 0xFF):
            logger.error(
                f"{lp} Invalid scene_id: {scene_id} must be 0-255 (1-byte field)"
            )
            return
        if (cct is None) == (rgb is None):
            logger.error(f"{lp} Exactly one of cct or rgb must be given")
            return
        if cct is not None and not (0 <= cct <= 100):
            logger.error(f"{lp} Invalid cct: {cct} must be 0-100")
            return
        if rgb is not None:
            r, g, b = rgb
            if not all(0 <= c <= 255 for c in (r, g, b)):
                logger.error(f"{lp} Invalid rgb: {rgb}, each channel must be 0-255")
                return
        else:
            r = g = b = 0
        if not (0 <= fade <= 0xFF):
            logger.error(f"{lp} Invalid fade: {fade} must be 0-255")
            return
        op = 0x8E
        action_type = 1  # ADD_ACTION (regular color state, not a Show/MultiColor)
        mode = 0  # regular/static color
        param = 0
        color_type = cct if cct is not None else 0xFE
        payload = (
            struct.pack(">B", 0xEE)
            + struct.pack(">BBB", 0x11, 0x02, action_type)
            + struct.pack(">B", scene_id)
            + struct.pack(">BBBBBB", mode, param, color_type, r, g, b)
            + struct.pack(">BB", fade, 0xFF)
        )
        cmd_ = 7 + len(payload)
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def remove_from_scene(
        self, scene_id: int, sub_id: Optional[int] = None
    ) -> None:
        """EXPERIMENTAL: removes THIS device's captured state from an
        existing scene (by scene_id) - the counterpart to add_to_scene().
        Unlike add_to_scene(), BOTH product-family branches are
        implemented here: RemoveDeviceSceneCommand.java's hub-routed path
        turned out to reuse the same trustworthy mo14054f() envelope
        already confirmed for set_group_membership()'s is_sol_lamp branch,
        not the more complex manually-built WriteBuffer/FrameCode frame
        that blocked add_to_scene()'s hub path - so there's no unconfirmed
        format to guess at here.

        Confirmed via RemoveDeviceSceneCommand.java (decompiled app):
        opcode array f34625q = `{0xEE,0x11,0x02,0x00}` (note the fixed
        trailing 0x00 - unlike add_to_scene()'s sibling command, there is
        no actionType/mode/color/fade field at all, since removing a
        device from a scene has nothing to configure) + sceneId (1 byte).

        Non-hub-routed (common case, `is_sol_lamp=False`): dispatched via
        the same `0x8E` "mesh-relay" substitution bug as add_to_scene/
        set_indicator_led/etc - the array's own leading `0xEE` is NOT the
        real outer op_code (that's the hardcoded `0x8E`), so it's included
        as literal payload data: `op=0x8E`,
        `payload=[0xEE,0x11,0x02,0x00,sceneId]` (5 bytes),
        `repeat_op_code=False`.

        Hub-routed (`is_sol_lamp=True`): dispatched via the trustworthy
        `mo14054f()` envelope with a genuine real `op_code=0xEE` - the
        array's own leading `0xEE` byte is the same byte the real app
        passes as `mo14054f()`'s op_code argument, then re-embeds inside
        its own payload array (`ArraysKt.plus(f34625q, sceneId)` is passed
        to `mo14054f((byte) -18, ...)` unmodified). cync-lan's own
        PacketBuilder already inserts a repeated op_code byte for this
        exact real-op case (`repeat_op_code=True`, the default - see
        set_group_membership()'s identical is_sol_lamp branch), so the
        payload given here omits that leading byte to avoid sending it
        twice: `op=0xEE`, `payload=[0x11,0x02,0x00,sceneId]` (4 bytes).

        Dispatched through the same `mo14054f()`/`mo14056h()` methods
        already proven to carry real TCP-relay traffic (unlike
        create_scene/create_schedule/add_automation's Hub-notification
        transport question) - only `cmd_` is PREDICTED via the length
        formula, not confirmed against a live capture.
        """
        lp = f"{self.lp}remove_from_scene:"
        _warn_experimental_cmd_code(lp, "remove_from_scene")
        if not (0 <= scene_id <= 0xFF):
            logger.error(
                f"{lp} Invalid scene_id: {scene_id} must be 0-255 (1-byte field)"
            )
            return
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        if self.is_sol_lamp:
            op = 0xEE
            payload = struct.pack(">BBB", 0x11, 0x02, 0x00) + struct.pack(
                ">B", scene_id
            )
            cmd_ = (
                7 + len(payload) + 1
            )  # +1: repeated op_code byte (repeat_op_code default True)
            await self.send_command(op, cmd_, _sub_id, payload, m_cb, lp)
        else:
            op = 0x8E
            payload = struct.pack(">BBBB", 0xEE, 0x11, 0x02, 0x00) + struct.pack(
                ">B", scene_id
            )
            cmd_ = 7 + len(payload)
            await self.send_command(
                op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
            )

    @staticmethod
    def _build_motion_sensor_settings_payload(
        setting_type: int,
        enabled: Optional[bool] = None,
        sensitivity: Optional[int] = None,
        delay_seconds: int = 0,
        deactivation_seconds: int = 0,
    ) -> bytes:
        """Build the payload's mesh-command portion (VendorID + sub-opcode +
        params) for a motion/ambient-light sensor settings write - NOT the
        full wire payload; set_motion_sensor_settings() prepends the 0xF7
        discriminator byte this originally-misread-as-op-code value turned
        out to actually be (see that method's docstring).

        Sourced from decompiling the current Cync Android app
        (MotionSensorSetting.java / SetMotionSensorSettingsCommand.java) -
        the shape below (SetMotionSensorSettingsCommand's own opcode array
        `{-9,17,2,7}`, i.e. `{0xF7,0x11,0x02,0x07}`) is confirmed against
        the decompiled app, cross-checked independently twice. What was
        NOT initially confirmed: that first 0xF7 byte was assumed to be
        cync-lan's own outer `op` argument (the "opcode + fixed VendorID
        prefix" pattern set_power/set_brightness use) - a real-hardware
        test proved that wrong (see set_motion_sensor_settings()).

        `cmd_` (the second envelope argument send_command()/build_control_packet()
        expects - see set_power/set_brightness/set_rgb for that pattern) was
        long unconfirmed: it has no equivalent field in any of the decompiled
        per-command byte arrays (those only cover the *inner* mesh command,
        not cync-lan's own outer envelope). It's since been PREDICTED (0x13)
        via the length formula in docs/mesh_opcodes.md's "TCP relay envelope
        research" (validated 3/3 against already-confirmed production
        commands, but the source class it's derived from is itself flagged
        @Deprecated in the decompiled app) - see set_motion_sensor_settings(),
        which wires this payload into a real, EXPERIMENTAL send.

        Wire format: VendorID (0x11 0x02) + sub-opcode (0x07, fixed - marks
        "sensor settings" as a command family) + an 8-byte params struct:
          [0]   type discriminator: 1=motion sensor, 2=ambient light sensor
          [1]   State write: enable flag (0/1). Parameters write: always 0.
          [2]   State write: 0. Parameters write: sensitivity enum byte.
          [3:5] State write: 0x0000. Parameters write: delaySeconds, big-endian u16.
          [5:7] State write: 0x0000. Parameters write: deactivationSeconds, big-endian u16.
          [7]   State write: 0xFF. Parameters write: 0x00.
        (State vs Parameters are two distinct app-side commands that share this
        8-byte shape; which one this builds is selected by whether `enabled`
        is passed.)

        setting_type: 1=motion sensor, 2=ambient light sensor
        """
        if setting_type not in (1, 2):
            raise ValueError("setting_type must be 1 (motion) or 2 (ambient light)")
        if enabled is not None:
            params = struct.pack(
                ">BBBHHB", setting_type, 1 if enabled else 0, 0, 0, 0, 0xFF
            )
        else:
            params = struct.pack(
                ">BBBHHB",
                setting_type,
                0,
                sensitivity or 0,
                delay_seconds,
                deactivation_seconds,
                0x00,
            )
        return struct.pack(">BBB", 0x11, 0x02, 0x07) + params

    async def set_motion_sensor_settings(
        self,
        setting_type: int,
        enabled: Optional[bool] = None,
        sensitivity: Optional[int] = None,
        delay_seconds: int = 0,
        deactivation_seconds: int = 0,
        sub_id: Optional[int] = None,
    ) -> None:
        """EXPERIMENTAL: writes motion/ambient-light sensor tuning via
        sub-command 0x07 - see _build_motion_sensor_settings_payload() for
        the confirmed inner-payload shape and the cmd_ prediction's
        provenance. See _warn_experimental_cmd_code.

        Corrected after a real-hardware test of this command's sibling
        set_indicator_led (same command family) came back a total no-op:
        the outer op is actually the hardcoded 0x8E "mesh-relay" op (traced
        in the decompiled app's XlinkDeviceManager.CommandDelegate.h()),
        not 0xF7 - that byte is the payload's own leading discriminator
        byte, not cync-lan's outer envelope op. Independently confirmed
        against a real captured packet (docs/debugging_sessions/3 devices/
        Plug - Toggle Power/Plug.md) - see
        PacketBuilder.build_control_packet's repeat_op_code param.

        Operational prerequisite, RESOLVED against decompiled source: the
        real Cync app requires physically waking the sensor first (press
        and hold its off button ~5s until the LED turns green) before it
        accepts settings edits. Confirmed this "discoverable" gate is just
        the device's ordinary mesh online/offline status (real app checks
        MotionSensorServiceDefault.isOnline(), same StateFlow every device
        type reports) - not a BLE/GATT discoverability scan, and no
        programmatic wake command exists anywhere in the app's source. The
        real app's own writeSettings/writeSchedule silently return fake
        success without transmitting anything if the target is offline -
        callers of this method should check bridge/online status first
        (the equivalent signal cync-lan already tracks) rather than send
        blind. See docs/mesh_opcodes.md's "Operational prerequisite"
        section for the full research trail.
        """
        lp = f"{self.lp}set_motion_sensor_settings:"
        _warn_experimental_cmd_code(lp, "set_motion_sensor_settings")
        try:
            inner_payload = self._build_motion_sensor_settings_payload(
                setting_type, enabled, sensitivity, delay_seconds, deactivation_seconds
            )
        except ValueError as e:
            logger.error(f"{lp} {e}")
            return
        op = 0x8E
        cmd_ = 0x13
        payload = struct.pack(">B", 0xF7) + inner_payload
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    # MotionSensorResponseMode.java's ordinals (the natural/public input value)
    # mapped to their real wire-format flags-byte bits - NOT the same numbers,
    # confirmed via SetMotionSensorScheduleCommand.m14101x()'s if/else-if chain,
    # not derived from the ordinals themselves. OCCUPANCY sets no bit at all
    # (the implicit "else" case).
    _MOTION_SCHEDULE_MODE_BITS = {
        0: 0x80,
        1: 0x00,
        2: 0x20,
        3: 0x10,
    }  # DISABLED/OCCUPANCY/VACANCY/SIMPLE

    async def set_motion_sensor_schedule(
        self,
        slot_id: int,
        mode: int,
        start_hour: int,
        start_minute: int,
        end_hour: int,
        end_minute: int,
        brightness: int,
        cct: Optional[int] = None,
        rgb: Optional[Tuple[int, int, int]] = None,
        sub_id: Optional[int] = None,
    ) -> None:
        """EXPERIMENTAL: writes one of a group's 4 fixed motion-sensor
        schedule slots (see docs/cync_automations.md for the full native
        data model this writes, and docs/mesh_opcodes.md's "Motion-sensor
        schedule write" section for the wire format this implements).

        Confirmed via SetMotionSensorScheduleCommand.m14101x() to route
        through the exact same op-family bug already fixed (and confirmed
        working on real hardware) for set_indicator_led/
        set_motion_sensor_settings - the real outer op is the hardcoded
        0x8E "mesh-relay" op, not 0xF7 (the payload's own leading
        discriminator byte). Unlike those two siblings, this specific
        command has never itself been tested against real hardware -
        cmd_ (0x14) is PREDICTED via the length formula, not confirmed.

        Sent to an individual device (self.id), not a group MeshAddress -
        confirmed the real app fans this out per member device of the
        group rather than ever sending it once to a synthesized group
        address (MotionSensorServiceDefault.java's writeSchedule()).

        slot_id: 0=Morning, 1=Daytime, 2=Evening, 3=Sleep (matches
        docs/cync_automations.md's cloud-JSON slot numbering exactly).
        mode: 0=disabled, 1=occupancy, 2=vacancy, 3=simple
        (MotionSensorResponseMode.java ordinals - vacancy exists at the
        wire level but wasn't traced to a reachable UI path in the app).
        start_hour/end_hour: 0-23. start_minute/end_minute: 0-59.
        brightness: 0-100.
        cct: 0-100 (0=warmest, 100=coolest) - mutually exclusive with rgb.
        rgb: (r, g, b), each 0-255 - mutually exclusive with cct.
        Exactly one of cct/rgb must be given.

        Operational prerequisite, RESOLVED against decompiled source: same
        physical-wake requirement as set_motion_sensor_settings above
        (hold the sensor's off button ~5s until the LED turns green) - see
        that method's docstring and docs/mesh_opcodes.md's "Operational
        prerequisite" section for the full research trail (confirmed:
        ordinary online/offline status, not a BLE scan; no programmatic
        wake exists; real app silently no-ops this command family when
        the target is offline rather than erroring).
        """
        lp = f"{self.lp}set_motion_sensor_schedule:"
        _warn_experimental_cmd_code(lp, "set_motion_sensor_schedule")
        if slot_id not in (0, 1, 2, 3):
            logger.error(f"{lp} Invalid slot_id: {slot_id} must be 0-3")
            return
        if mode not in self._MOTION_SCHEDULE_MODE_BITS:
            logger.error(f"{lp} Invalid mode: {mode} must be 0-3")
            return
        if not (0 <= start_hour <= 23 and 0 <= end_hour <= 23):
            logger.error(f"{lp} Invalid hour: start_hour/end_hour must be 0-23")
            return
        if not (0 <= start_minute <= 59 and 0 <= end_minute <= 59):
            logger.error(f"{lp} Invalid minute: start_minute/end_minute must be 0-59")
            return
        if not (0 <= brightness <= 100):
            logger.error(f"{lp} Invalid brightness: {brightness} must be 0-100")
            return
        if (cct is None) == (rgb is None):
            logger.error(f"{lp} Exactly one of cct or rgb must be given")
            return

        flags = slot_id | self._MOTION_SCHEDULE_MODE_BITS[mode]
        if rgb is not None:
            r, g, b = rgb
            if not all(0 <= c <= 255 for c in (r, g, b)):
                logger.error(f"{lp} Invalid rgb: each channel must be 0-255")
                return
            flags |= 0x40
            color = (r, g, b)
        else:
            if not (0 <= cct <= 100):
                logger.error(f"{lp} Invalid cct: {cct} must be 0-100")
                return
            color = (cct, 0x00, 0x00)

        op = 0x8E
        cmd_ = 0x14
        payload = struct.pack(
            ">BBBBBBBBBBBBB",
            0xF7,
            0x11,
            0x02,
            0x0B,
            flags,
            start_hour,
            start_minute,
            end_hour,
            end_minute,
            brightness,
            *color,
        )
        _sub_id = sub_id if sub_id is not None else 0x00
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )

    async def set_indicator_led(
        self,
        mode: int,
        color: int,
        brightness: int,
        wifi_disconnect_blink: bool = False,
        sub_id: Optional[int] = None,
    ) -> None:
        """Sets the device's small status/indicator LED
        (mode/color/brightness) via sub-command 0x06
        (SetStatusIndicatorSettingsCommand, confirmed payload shape) -
        distinct from the device's main light output.

        mode: 0=always on, 1=always off, 2=normal (confirmed,
        LEDIndicatorMode.java). color: 0=white, 1=red, 2=green, 3=blue -
        a 4-value enum, not full RGB (confirmed, LEDIndicatorColor.java).
        brightness: 1-100. wifi_disconnect_blink: blink the indicator when
        WiFi is disconnected.

        A real-hardware test of this exact command with the original guess
        (`op=0xF7`) came back a total no-op (device did nothing, no error -
        fire-and-forget, no ACK checked). Root cause: SetStatusIndicatorSettingsCommand's
        own "opcode array" `{0xF7,0x11,0x02,0x06}` was misread as cync-lan's
        outer `op` (0xF7) + a payload starting `0x11,0x02,0x06,...`.
        Tracing the actual send path in the decompiled app
        (XlinkDeviceManager.CommandDelegate.h()) showed the real outer op
        is a hardcoded 0x8E "mesh-relay" op used across several command
        types (indicator LED, motion sensor settings, scenes) - the 0xF7
        is just that array's own leading byte, i.e. part of the payload,
        not cync-lan's envelope op. Independently corroborated against a
        real captured packet (docs/debugging_sessions/3 devices/
        Plug - Toggle Power/Plug.md): its checksum only balances with
        op=0x8E and no repeated op_code byte before the payload - see
        PacketBuilder.build_control_packet's repeat_op_code param.

        CONFIRMED WORKING on real hardware with the corrected op/payload
        shape below (op=0x8E, cmd_=0x0E, repeat_op_code=False) - no longer
        flagged via _warn_experimental_cmd_code, since both op_code and
        cmd_code are now proven, not predicted. See docs/mesh_opcodes.md.
        """
        lp = f"{self.lp}set_indicator_led:"
        if mode not in (0, 1, 2):
            logger.error(
                f"{lp} Invalid mode: {mode} must be 0 (always on), 1 (always off), or 2 (normal)"
            )
            return
        if color not in (0, 1, 2, 3):
            logger.error(
                f"{lp} Invalid color: {color} must be 0-3 (white/red/green/blue)"
            )
            return
        if not (1 <= brightness <= 100):
            logger.error(f"{lp} Invalid brightness: {brightness} must be 1-100")
            return

        op = 0x8E
        cmd_ = 0x0E
        _sub_id = sub_id if sub_id is not None else 0x00
        # Payload: 0xF7 (leading discriminator byte, previously mistaken
        # for the outer op) + 0x11, 0x02, 0x06, (mode<<4)|color,
        # brightness, wifi_disconnect_flag - 7 bytes.
        payload = struct.pack(
            ">BBBBBBB",
            0xF7,
            0x11,
            0x02,
            0x06,
            (mode << 4) | color,
            brightness,
            1 if wifi_disconnect_blink else 0,
        )
        m_cb = ControlMessageCallback(
            msg_id=0x00, message=None, sent_at=0.0, callback=None
        )
        await self.send_command(
            op, cmd_, _sub_id, payload, m_cb, lp, repeat_op_code=False
        )


class CyncTCPSession:
    """
    A class to interact with a Cync TCP connection (device or mobile app) via an async socket reader/writer.
    """

    lp: str = "TCP:"
    tasks: Tasks
    reader: Optional[asyncio.StreamReader]
    writer: Optional[asyncio.StreamWriter]
    mitm_mode: bool = False
    passthrough: bool = False
    messages: MessageCache
    read_cache: List[CacheData]
    needs_more_data = False
    is_app: bool
    node: Optional[CyncDevice] = None
    dev_last_packet_ts: Optional[float] = None
    proxy_last_packet_ts: Optional[float] = None
    mitm_button_added: bool

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ip_address: str,
    ):
        if not ip_address:
            raise ValueError(
                f"A valid IP address must be provided to {CyncTCPSession.__class__.__name__} constructor"
            )
        self.lp = f"{ip_address}:"
        self.tasks = Tasks()
        self.mitm_button_added = False
        self.is_app = False
        self.name: Optional[str] = None
        self.first_83_packet_checksum: Optional[int] = None
        self.ready_to_control = False
        self.version: Optional[int] = None
        self.version_str: Optional[str] = None
        self.protocol_version: Optional[int] = None
        self.protocol_version_str: Optional[str] = None
        self.device_type_id: Optional[int] = None
        self.device_timestamp: Optional[str] = None
        self.messages = MessageCache()
        # Per connection. A list on the class is shared by every connection.
        self.read_cache = []
        self.xa3_msg_id: bytes = bytes([0x00, 0x00, 0x00])
        self.queue_id: bytes = b""
        self._unknown_mesh_ids: Dict[int, int] = {}
        self.ip_address: Optional[str] = ip_address
        self.read_lock = asyncio.Lock()
        self.write_lock = asyncio.Lock()
        self._reader: asyncio.StreamReader = reader
        self._writer: asyncio.StreamWriter = writer
        self._closing = False
        self.control_bytes = [0x00, 0x00]
        self.mitm_mode = False
        self.passthrough = False
        self.mitm_bytes_to_cloud = 0
        self.mitm_bytes_from_cloud = 0
        self.mitm_logger: Optional[logging.Logger] = None
        self.log_start_time = None
        self.cloud_reader: asyncio.StreamReader = None
        self.cloud_writer: asyncio.StreamWriter = None
        self.allowed_to_connect: bool = False
        self._closed = False
        self.closing = False
        self.mitm_button_added = False

    async def existing_init(self):
        """Used when replacing an existing TCP connection, when a device reconnects"""
        lp = f"{self.lp}existing init:"
        self._closed = False
        self.closing = False
        self.xa3_msg_id: bytes = bytes([0x00, 0x00, 0x00])
        self.queue_id: bytes = b""
        self._unknown_mesh_ids: Dict[int, int] = {}
        self.first_83_packet_checksum: Optional[int] = None
        self.ready_to_control = False
        self.protocol_version_str: Optional[str] = None
        self.version: Optional[int] = None
        self.version_str: Optional[str] = None
        self.protocol_version: Optional[int] = None
        self.device_type_id: Optional[int] = None
        self.device_timestamp: Optional[str] = None
        self.messages = MessageCache()
        # Half a packet from the old connection is no start for the new one.
        self.read_cache = []
        self.needs_more_data = False
        self.lp = f"{self.ip_address}:"
        self.tasks = Tasks()
        if self.mitm_mode is True:
            logger.debug(
                f"{lp} MITM mode is active, making sure the proxy is started..."
            )
            # g.mqtt_client is None for anyone running without MQTT (the CLI,
            # and the HA integration before its bridge is up). This branch used
            # to be reached only after someone pressed a per-device switch, by
            # which point a client always existed; cloud passthrough puts every
            # reconnect through it, so the None case is now ordinary rather
            # than theoretical.
            if self.node and g.mqtt_client is not None:
                await g.mqtt_client.add_mitm_button(self.node)
            if not self.is_proxy_good():
                await self.stop_proxy()
                await asyncio.sleep(0.25)
                await self.start_proxy()
            else:
                logger.debug(f"{lp} Proxy connection is up!")

    async def start_proxy(self) -> None:
        lp = f"{self.lp}start proxy:"
        try:
            ssl_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

            cloud_host, cloud_port = _cloud_endpoint()
            logger.info(
                f"{lp} Connecting to Cync Cloud via IP ({cloud_host}:{cloud_port})..."
            )
            self.cloud_reader, self.cloud_writer = await asyncio.open_connection(
                cloud_host, cloud_port, ssl=ssl_context
            )
            # getattr, not self.node.id: the third place this bit. Every
            # caller used to arrive from a per-node switch entity, so a node
            # always existed by the time the proxy started. Cloud passthrough
            # starts it while the session is still being accepted, before the
            # device has identified itself - and because this is only a task
            # *name*, the AttributeError surfaced as "failed to start MITM"
            # with the real cause buried, then silently fell back to
            # local-only. Caught by tests/test_e2e_session.py, which is the
            # first thing to run this path over a real socket.
            node_id = getattr(self.node, "id", None)
            self.tasks.proxy_task = asyncio.create_task(
                self._cloud_proxy_task(),
                name=f"proxy_task-{self.ip_address}_ID:{node_id}",
            )
            self.tasks.proxy_conn_watcher = asyncio.create_task(
                self.connection_watcher_task(ConnectionType.proxy),
                name=f"proxy_connection_watcher-{self.ip_address}",
            )
        except Exception as e:
            logger.error(f"{lp} Failed to start MITM: {e}")
            await self.stop_proxy()
            # The other way a passthrough session ends up relaying to
            # nothing: the reconnect path and the idle-connection watcher
            # both restart the proxy directly, and a cloud that is still
            # unreachable leaves mitm_mode set with no relay behind it. On
            # first setup this is a no-op - enable_passthrough sets the flag
            # only after start_proxy has succeeded, so there is nothing to
            # fall back from.
            await self._fall_back_to_local_control()

    async def start_mitm(self) -> None:
        """Connect to Cync Cloud and start proxying."""
        lp = f"{self.lp}mitm:start:"
        if self.mitm_mode and self.cloud_writer:
            logger.debug(
                f"{lp} MITM is already set to True and active, skipping starting of mitm mode..."
            )
            return
        self._setup_mitm_logger()
        try:
            await self.start_proxy()
            logger.info(
                f"{lp} MITM mode enabled, closing TCP connection to force device to reconnect and handshake with cloud through this proxy..."
            )
            # close the conneciton but dont remove the mitm button
            asyncio.create_task(self.close(False))
        except asyncio.CancelledError:
            logger.debug(f"{lp} start_mitm task was cancelled...")
        except Exception as e:
            logger.exception(f"{lp} Failed to start MITM: {e}")

        else:
            self.mitm_mode = True

    @property
    def observe_only(self) -> bool:
        """MITM capture mode: relay everything, and stay off the wire.

        `mitm_mode` used to mean two things at once - "relay to the cloud"
        and "send nothing of our own" - which was fine while its only caller
        was the per-device capture switch. There the cloud drives the device
        and anything we inject pollutes the capture, so silence is the point.

        Cloud passthrough reused the same flag and inherited that silence,
        which disabled every light in the house: commands were built, logged
        and then dropped. The option exists to relay *and* keep working, so
        the two meanings have to come apart.

        Acks stay suppressed in both modes - the cloud answers the device's
        handshake and a second ack from us would be a duplicate. Only our own
        outbound traffic is at issue here.
        """
        return self.mitm_mode and not self.passthrough

    async def enable_passthrough(self) -> bool:
        """Relay this session to the cloud from its first byte.

        The difference from start_mitm() is the missing reconnect. That
        method exists to be flicked on mid-session by a switch entity, and
        it has to hang up afterwards: the device is already several packets
        into a handshake with us, so the cloud would receive a conversation
        starting from the middle and reject it. Forcing a reconnect makes
        the device start over with the proxy in place from the beginning.

        The option this serves has no such problem. It is consulted while a
        freshly accepted session is being wired up, before its receive task
        exists and therefore before a single byte has been read, so the
        handshake reaches the cloud intact and hanging up would only produce
        a reconnect loop.

        Returns whether the relay is up. False leaves the session in
        ordinary local-only mode rather than failing it - the cloud being
        unreachable is not a reason to stop controlling lights.
        """
        lp = f"{self.lp}passthrough:"
        if self.mitm_mode and self.cloud_writer:
            # Deliberately does not set `passthrough`. Arriving here with a
            # live relay we did not start means the per-device capture switch
            # owns this session, and capture is an explicit per-device choice
            # that outranks the global option - flipping the flag would end
            # the silence that is the whole point of it.
            return True
        try:
            self._setup_mitm_logger()
        except Exception as exc:  # noqa: BLE001 - a logger must not cost a device
            logger.warning(f"{lp} could not set up capture logging: {exc}")
        await self.start_proxy()
        if not self.cloud_writer:
            # start_proxy() logs the cause and cleans up after itself.
            logger.warning(
                f"{lp} could not reach the cloud - continuing without passthrough "
                "for this session. Local control is unaffected."
            )
            return False
        self.mitm_mode = True
        self.passthrough = True
        logger.info(
            f"{lp} relaying this session to the cloud, still controlling locally"
        )
        return True

    def is_proxy_good(self) -> bool:
        if self.tasks.proxy_task and not self.tasks.proxy_task.done():
            logger.debug(f"{self.lp} Proxy task is active!")
        elif not self.tasks.proxy_task:
            logger.debug(f"{self.lp} Proxy receive task is None, need to restart...")
            return False
        elif self.tasks.proxy_task.done():
            logger.debug(f"{self.lp} Proxy receive task is done, need to restart...")
            return False

        if self.tasks.proxy_conn_watcher and not self.tasks.proxy_conn_watcher.done():
            logger.debug(f"{self.lp} Proxy connection watcher task is active!")
        elif not self.tasks.proxy_conn_watcher:
            logger.debug(
                f"{self.lp} Proxy connection watcher task is None, need to restart..."
            )
            return False
        elif self.tasks.proxy_conn_watcher.done():
            logger.debug(
                f"{self.lp} Proxy connection watcher task is done, need to restart..."
            )
            return False

        if self.cloud_reader:
            logger.debug(f"{self.lp} Cloud reader is active!")
        else:
            logger.debug(f"{self.lp} Cloud reader is None, need to restart...")
            return False

        if self.cloud_writer:
            logger.debug(f"{self.lp} Cloud writer is active!")
        else:
            logger.debug(f"{self.lp} Cloud writer is None, need to restart...")
            return False

        return True

    async def stop_proxy(self) -> None:
        # Both awaits below caught `Exception`, which does NOT include
        # asyncio.CancelledError - it has inherited from BaseException since
        # Python 3.8. Awaiting a task you just cancelled is precisely how you
        # get one, so every stop_proxy() call raised CancelledError out of the
        # first await and abandoned the rest of its own teardown: the cloud
        # writer was never closed, the connection watcher kept running, and
        # the caller (stop_mitm, and close() through it) saw its own shutdown
        # cancelled. _cloud_proxy_task already handles cancellation correctly
        # and says why; this is the same lesson one frame up.
        #
        # Found by tests/test_e2e_session.py - a real socket meant the proxy
        # task was genuinely mid-read at cancellation, which is when this
        # fires. The existing tests mock open_connection, so the task never
        # had anything to be cancelled out of.
        lp = f"{self.lp}stop proxy:"
        if self.tasks.proxy_task and not self.tasks.proxy_task.done():
            logger.debug(f"{lp} Cancelling proxy task...")
            self.tasks.proxy_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self.tasks.proxy_task
        self.tasks.proxy_task = None
        logger.debug(f"{lp} Proxy task stopped")

        if self.tasks.proxy_conn_watcher and not self.tasks.proxy_conn_watcher.done():
            logger.debug(f"{lp} Cancelling proxy connection watcher task...")
            self.tasks.proxy_conn_watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self.tasks.proxy_conn_watcher
            self.tasks.proxy_conn_watcher = None
            logger.debug(f"{lp} Proxy connection watcher task stopped")

        if self.cloud_reader:
            try:
                self.cloud_reader.feed_eof()
                logger.debug(f"{lp} Fed eof to cloud_reader")
            except Exception as e:
                logger.debug(f"{lp} Cloud reader feed_eof error (ignored): {e}")
        self.cloud_reader = None

        if self.cloud_writer:
            logger.debug(f"{lp} Closing cloud writer...")
            try:
                self.cloud_writer.close()
                await asyncio.wait_for(self.cloud_writer.wait_closed(), timeout=5.0)
                logger.debug(f"{lp} Cloud writer closed cleanly")
            except asyncio.TimeoutError:
                logger.warning(
                    f"{lp} Cloud writer.wait_closed() timed out, continuing anyway"
                )
            except Exception as e:
                logger.debug(f"{lp} Cloud writer close error (ignored): {e}")
        self.cloud_writer = None

        self.mitm_bytes_to_cloud = 0
        self.mitm_bytes_from_cloud = 0
        # `passthrough` deliberately survives this. It is not connection state
        # like the counters and the streams above - it is the reason we are
        # relaying at all, and it has to live exactly as long as `mitm_mode`
        # does. Clearing it here left `mitm_mode` True and `passthrough` False,
        # which is the "capture switch" combination: observe_only became True
        # and the session stopped writing anything of its own.
        #
        # Nothing has to go wrong to reach that. The reconnect path and the
        # idle-cloud-connection watcher both call stop_proxy() followed by
        # start_proxy() directly, never enable_passthrough(), so the flag was
        # cleared and never restored. A session degraded permanently on its
        # first cloud reconnect and only a Home Assistant restart brought it
        # back. Measured on a live 46-session install: 21 sessions silently
        # mute, and because send_command broadcasts over CYNC_CMD_BROADCASTS=2
        # randomly sampled bridges, ~20% of commands lost every copy. That is
        # the 0.10.2 bug again, arriving by a route the fix did not cover, and
        # intermittent enough to read as flaky hardware.
        logger.debug(f"{lp} Proxy closed!")

    async def stop_mitm(self) -> None:
        """Close cloud connection and stop proxying."""
        lp = f"{self.lp}close mitm:"
        logger.debug(f"{lp} closing...")
        # if self.mitm is True or self.cloud_reader or self.cloud_writer:
        await self.stop_proxy()
        self.mitm_mode = False
        self.passthrough = False
        self.mitm_logger = None
        logger.info(
            f"{self.lp} MITM Mode disabled, forcing disconnect to enable normal operation..."
        )
        await self.close()

    async def _cloud_proxy_task(self):
        """Reads from cloud and writes to device."""
        lp = f"{self.lp}mitm:proxy:"
        logger.debug(f"{lp} listening for data from the Cync cloud...")
        try:
            while self.cloud_reader:
                data = await self.cloud_reader.read(STREAM_CHUNK_SIZE)
                if not data:
                    # EOF - the cloud closed its side. StreamReader.read()
                    # returns b"" immediately and forever once that happens,
                    # so the old `pass` here spun this loop at 100% CPU for
                    # as long as MITM mode stayed on.
                    logger.debug(f"{lp} cloud closed the connection (EOF)")
                    break
                self.proxy_last_packet_ts = time.time()
                self.mitm_logger.debug(
                    format_socat_style(
                        data, "from_cloud", self.ip_address, self.mitm_bytes_from_cloud
                    )
                )
                self.mitm_bytes_from_cloud += len(data)
                self.writer.write(data)
                await self.writer.drain()
        except asyncio.CancelledError:
            # `name` was never defined here - cancellation is this task's
            # NORMAL shutdown path (stop_mitm/close), so every clean stop
            # raised NameError out of the handler instead of re-raising
            # CancelledError, breaking cancellation semantics.
            logger.debug(f"{lp} Task CANCELED cleanly, re-raising...")
            raise
        except Exception as e:
            logger.error(f"{lp} Error in cloud proxy: {e}")

        logger.debug(f"{lp} FINISHED")

        # Reaching here means the relay ended on its own - EOF from the cloud,
        # or a read error. A deliberate teardown (stop_mitm, close) cancels
        # this task instead, and the CancelledError above re-raises before it
        # can get this far, so this cannot fire on a session being shut down.
        #
        # Scheduled rather than awaited: the fallback calls stop_proxy(),
        # which cancels *this* task, and a task that cancels itself mid-await
        # abandons the rest of its own teardown. By the time the new task
        # runs, this one is done and stop_proxy's `not .done()` guards skip it.
        if self.passthrough:
            asyncio.create_task(
                self._fall_back_to_local_control(),
                name=f"passthrough_fallback-{self.ip_address}",
            )

    async def _fall_back_to_local_control(self) -> None:
        """Hand the acks back when the cloud we were relaying to has gone.

        `enable_passthrough()` promises that being unable to phone home is
        not a reason to stop controlling lights, and that held only for a
        cloud already down when the session was accepted. One that died
        mid-session left `mitm_mode` set with nothing behind it, and every
        ack in `_dispatch_device_request` is gated on `not self.mitm_mode` -
        correct while relaying, because the cloud answers the device's
        handshake and a second ack from us would be a duplicate, and wrong
        the moment there is no cloud to answer. Confirmed over a real socket
        in tests/test_e2e_session.py: kill the cloud, send a 0x43, and the
        device gets silence.

        Commands still went out (that is what `passthrough` bought in
        0.10.2), so this was quieter than the 0.9.0 outage - the device was
        controllable but unacknowledged, which is the kind of half-working
        that gets blamed on the mesh.

        A capture session is deliberately left alone. There `mitm_mode` is
        set by `start_mitm()` with `passthrough` False, silence is the
        point, and answering in the cloud's place would put our own packets
        in the log the user turned the switch on to collect. Telling the two
        apart is the second thing the `passthrough` flag has bought.
        """
        if not self.passthrough:
            return
        lp = f"{self.lp}passthrough:"
        logger.warning(
            f"{lp} lost the cloud connection - continuing with local control "
            "for this session. Acks are ours again until it reconnects."
        )
        await self.stop_proxy()
        self.mitm_mode = False
        self.passthrough = False
        # Dropped so a later enable_passthrough() opens a fresh capture log
        # rather than reusing a handler for a relay that no longer exists.
        self.mitm_logger = None

    def _setup_mitm_logger(self):
        """Initializes a rotating file logger for this specific connection."""
        lp = f"{self.lp}mitm logger:"
        # Every reference to self.node here is guarded. The only caller used
        # to be start_mitm(), reachable from a per-node switch entity and so
        # never without one; cloud passthrough calls this while the session
        # is still being accepted, which is before the device has said who it
        # is. Unguarded, `identifier` was simply never assigned on that path
        # (UnboundLocalError below) and the two log lines dereferenced None.
        node_id = getattr(self.node, "id", None)
        if self.mitm_logger:
            logger.debug(f"{lp} Already setup for Node: '{self.name}' (ID: {node_id})")
            return
        # Differentiate between App (by IP) and Device (by ID), falling back
        # to the address when the node is not known yet - it always resolves,
        # and a session only ever has one address.
        conn_type = "app" if self.is_app else "dev"
        by_address = f"{conn_type}_{self.ip_address.replace('.', '-')}"
        identifier = by_address if node_id is None else f"{conn_type}_{node_id}"
        logger_name = f"MITM {conn_type}:{self.ip_address}"
        mitm_logger = logging.getLogger(logger_name)
        self.mitm_logger = mitm_logger
        if self.is_app and not g.env.app_mitm_logging:
            logger.warning(
                f"{lp} This is an App TCP connection and global App MITM logging is disabled, "
                f"not logging this proxied connection..."
            )
            return
        self.log_start_time = datetime.datetime.now().strftime("%Y%m%d")
        # A capture log is a diagnostic convenience. Failing to create one
        # must never cost the connection - and it did: CYNC_MITM_LOG_DIR is
        # frozen at import from CYNC_CONFIG_DIR, which defaults to
        # /root/cync-lan/config. Anywhere that path is not writable (a HA
        # container, a read-only root, a consumer that sets its config dir
        # after cync_lan.const was already imported) this mkdir raised, the
        # OSError escaped enable_passthrough and start_tasks, and
        # _register_new_connection logged it and never registered the device.
        # With cloud passthrough on, that dropped EVERY device rather than
        # just the relay.
        log_dir = Path(CYNC_MITM_LOG_DIR)
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(log_dir, 0o777)
        except OSError as exc:
            logger.warning(
                f"{lp} cannot write capture logs to {log_dir} ({exc}); "
                "continuing without them - traffic is unaffected"
            )
            return
        log_file = log_dir / f"mitm_{identifier}-{self.log_start_time}.log"
        formatter = logging.Formatter(
            "%(asctime)s.%(msecs)03d [%(name)s] %(message)s",
            datefmt="%Y/%m/%d %H:%M:%S",
        )

        self.mitm_logger.setLevel(logging.DEBUG)
        self.mitm_logger.propagate = False

        try:
            file_handler = make_capture_handler(log_file)
        except OSError as exc:
            logger.warning(
                f"{lp} cannot open {log_file} ({exc}); continuing without "
                "capture logs - traffic is unaffected"
            )
            return
        file_handler.setFormatter(formatter)
        self.mitm_logger.addHandler(file_handler)
        # Each day is a new file name here, so the handler's own backupCount
        # never sees yesterday's files - sweep the directory instead.
        prune_old_logs(log_dir)
        if (CYNC_MITM_DEV_LOGGER and not self.is_app) or (
            CYNC_MITM_APP_LOGGER and self.is_app
        ):
            stdout_handler = logging.StreamHandler(sys.stdout)
            stdout_handler.setLevel(logging.DEBUG)
            stdout_handler.setFormatter(formatter)
            self.mitm_logger.addHandler(stdout_handler)
        with contextlib.suppress(OSError):
            os.chmod(log_file, 0o777)
        logger.debug(
            f"Created a MITM logger for node: '{self.name}' (ID: {node_id}) -> {log_file}"
        )

    async def blackhole(self, should_sleep: bool):
        lp = f"{self.lp}"
        if self.reader is None and self.writer is None:
            # Already blackholed/closed - calling this twice on the same
            # session used to hit self.reader.feed_eof() on a None reader,
            # raising AttributeError every time, logged as "Error closing
            # reader/writer: 'NoneType' object has no attribute 'feed_eof'".
            # Confirmed via a real user's logs showing this thousands of
            # times, alongside the same reconnect-storm pattern the
            # get_dev_tcp_pool fix above addresses. Idempotent no-op now.
            logger.debug(f"{lp} blackhole() called on an already-closed session, no-op")
            return False
        if should_sleep is True:
            await asyncio.sleep(TCP_BLACKHOLE_DELAY)
        try:
            if self.reader is not None:
                self.reader.feed_eof()
            if self.writer is not None:
                self.writer.close()
                task = asyncio.create_task(self.writer.wait_closed())
                await asyncio.wait([task], timeout=5)
        except asyncio.CancelledError as ce:
            logger.debug(f"{lp} Task cancelled: {ce}")
            raise ce
        except Exception as e:
            logger.error(f"{lp} Error closing reader/writer: {e}", exc_info=True)
        finally:
            self.reader = None
            self.writer = None
        return False

    async def can_connect(self) -> bool:
        """Based on TCP_WHITELIST and MAX_TCP_CONN, should only be used on Cync device connections"""
        lp = f"{self.lp}:can connect:"
        tcp_dev_len = len(g.ncync_server.tcp_connections)
        # .get(): this dict is reset on every nCyncServer construction (an
        # entry reload), while a session object can outlive that - a direct
        # subscript would KeyError on the next packet from such a session.
        num_attempts = g.ncync_server.tcp_conn_attempts.get(self.ip_address, 1)
        if self.mitm_mode:
            logger.debug(f"{lp} MITM active, skipping connection check...")
            self.allowed_to_connect = True

        elif (
            (g.ncync_server.shutting_down is True)
            or (tcp_dev_len >= CYNC_MAX_TCP_CONN)
            or (CYNC_TCP_WHITELIST and self.ip_address not in CYNC_TCP_WHITELIST)
        ):
            reason = ""
            if g.ncync_server.shutting_down is True:
                reason = "CyncLAN server is shutting down, "
            _sleep = False
            if tcp_dev_len >= CYNC_MAX_TCP_CONN:
                reason = f"CyncLAN server max ({tcp_dev_len}/{CYNC_MAX_TCP_CONN}) TCP connections reached, "
                _sleep = True
            elif CYNC_TCP_WHITELIST and self.ip_address not in CYNC_TCP_WHITELIST:
                reason = f"IP not in CyncLAN server whitelist -> {CYNC_TCP_WHITELIST}, "
                _sleep = True
            # show a reminder every 20 reconnections
            tst_ = (num_attempts == 1) or (num_attempts % 20 == 1)
            lmsg = f"{lp} {reason}rejecting new connection..."
            if tst_:
                logger.warning(lmsg)
            self.allowed_to_connect = False
            await self.blackhole(_sleep)

        else:
            self.allowed_to_connect = True

        return self.allowed_to_connect

    async def start_tasks(self):
        """Start background tasks safely, ensuring old ones are killed first."""

        if self.tasks.receive and not self.tasks.receive.done():
            self.tasks.receive.cancel()
            try:
                await self.tasks.receive
            except asyncio.CancelledError:
                pass

        if self.tasks.callback_cleanup and not self.tasks.callback_cleanup.done():
            self.tasks.callback_cleanup.cancel()
            try:
                await self.tasks.callback_cleanup
            except asyncio.CancelledError:
                pass

        if self.tasks.dev_conn_watcher and not self.tasks.dev_conn_watcher.done():
            self.tasks.dev_conn_watcher.cancel()
            try:
                await self.tasks.dev_conn_watcher
            except asyncio.CancelledError:
                pass

        # Cloud passthrough, if it is switched on. This has to happen here and
        # not in receive_task: the relay must be in place before the first
        # read, or the cloud gets a stream whose handshake it never saw. By
        # this point the session is fully constructed and no byte has been
        # consumed, which is the only window where that is true.
        #
        # Sessions already relaying (existing_init restarting a proxy, or the
        # per-device switch) are left alone - enable_passthrough is a no-op
        # for them.
        if _cloud_passthrough_enabled() and not self.mitm_mode:
            await self.enable_passthrough()

        # python will garbage collect the task if you dont keep a reference
        self.tasks.receive = asyncio.create_task(
            self.receive_task(), name=f"receive_task-{self.ip_address}"
        )
        self.tasks.callback_cleanup = asyncio.create_task(
            self.callback_cleanup_task(), name=f"callback_cleanup-{self.ip_address}"
        )

    def get_ctrl_msg_id_bytes(self) -> List[int]:
        """
        Control packets need a number that gets incremented, it is used as a type of msg ID and
        in calculating the checksum. Result is mod 256 in order to keep it within 0-255.
        """
        id_byte, rollover_byte = self.control_bytes
        id_byte += 1
        if id_byte > 255:
            id_byte = id_byte % 256
            rollover_byte += 1

        self.control_bytes = [id_byte, rollover_byte]
        # logger.debug(f"{lp} new data: ctrl_byte={id_byte} rollover_byte={rollover_byte} // {self.control_bytes=}")
        return self.control_bytes

    async def parse_raw_data(self, data: bytes):
        """Extract single packets from raw data stream using metadata."""
        self.dev_last_packet_ts = ts = time.time()
        lp = f"{self.lp}extract:"
        if not data:
            logger.debug(f"{lp} No data to parse?")
            return
        if self.mitm_mode:
            # Log for devices or log for apps only if global toggle is ON
            if self.cloud_writer:
                should_log = not self.is_app or g.env.app_mitm_logging
                if should_log and self.mitm_logger:
                    self.mitm_logger.debug(
                        format_socat_style(
                            data, "to_cloud", self.ip_address, self.mitm_bytes_to_cloud
                        )
                    )
                self.cloud_writer.write(data)
                await self.cloud_writer.drain()
                self.mitm_bytes_to_cloud += len(data)
            else:
                logger.warning(
                    f"{lp} MITM mode enabled but the cloud writer is: {self.cloud_writer}"
                )
        raw_input = data
        data_to_cache = CacheData()
        data_to_cache.timestamp = ts
        data_to_cache.all_data = raw_input
        if self.needs_more_data:
            logger.debug(
                f"{lp} partial packet (needs_more_data), appending to previous data..."
            )
            if not self.read_cache:
                raise RuntimeError(f"{lp} No previous cache data to extract from!")

            cache: CacheData = self.read_cache[-1]
            data = cache.data + data
            data_to_cache.raw_data = data
            logger.debug(
                f"{lp} Data assembly: prev={cache.data_len}/{cache.needed_len} "
                f"curr={len(raw_input)} combined={len(data)}"
            )
            if CYNC_RAW:
                logger.debug(f"DBG>>>{lp}NEW DATA:\n{data}\n")
            self.needs_more_data = False

        loop_count = 0
        while data:
            loop_count += 1
            loop_lp = f"{lp}loop {loop_count}:"
            data_len = len(data)
            length_needed = data_len
            # An activation request only ever comes before the login that sets
            # queue_id. After that a leading 0x03 is junk like any other.
            is_activation = (
                data[0] in PacketBuilder.DEVICE_REQUEST_X03 and not self.queue_id
            )
            if data[0] in PacketBuilder.ALL_HEADERS or is_activation:
                if data_len > 4:
                    # [0:Header] [1] [2] [3:Multiplier] [4:Length]
                    pkt_len_multiplier = data[3]
                    packet_length = data[4]
                    # Length of payload + 5 bytes for the header itself
                    length_needed = (pkt_len_multiplier * 256) + packet_length + 5
                else:
                    # Not enough bytes yet to read the multiplier/length fields
                    # (offsets 3-4). length_needed was defaulted to data_len above,
                    # which made length_needed > data_len false, so this fragment
                    # got treated as a "complete" packet instead of waiting for
                    # more data - a TCP read split exactly here would misalign
                    # every following packet in the next read (confirmed via a
                    # real capture: a 2-byte "73 00" fragment got processed
                    # immediately, and the next read's continuation bytes were
                    # then misread as a new packet starting with a stray 0x00
                    # header, discarding several real device status updates).
                    # 5 is the minimum needed to compute a real length_needed.
                    length_needed = 5
                    logger.debug(f"DBG>>>{loop_lp} Packet length is less than 4 bytes")
            else:
                logger.warning(
                    f"{loop_lp} Unknown packet header: {data[0].to_bytes(1, 'big').hex(' ')}"
                )
                capture_unknown_packet(
                    loop_lp,
                    f"packet header {data[0]:#04x}",
                    data,
                )
                # Resync instead of discarding the rest of the buffer: length_needed
                # is still just data_len here, so without this the whole remaining
                # buffer - which can contain a real, otherwise-valid packet stream
                # sitting right after a few stray/misaligned bytes - would be handed
                # to parse_packet as one blob and silently dropped. Confirmed via a
                # real capture: "00 00 84 7e 73 ..." led with 4 junk bytes followed
                # by a fully valid MeshInfo burst covering ~40 devices that would
                # otherwise have been lost entirely. Scan forward for the next
                # recognized header and resume from there.
                resync_idx = 1
                while (
                    resync_idx < data_len
                    and data[resync_idx] not in PacketBuilder.ALL_HEADERS
                ):
                    resync_idx += 1
                logger.debug(
                    f"{loop_lp} Resyncing: dropping {resync_idx} leading byte(s)"
                )
                data = data[resync_idx:]
                continue

            if length_needed > data_len:
                self.needs_more_data = True
                logger.debug(
                    f"{loop_lp} Packet requires more data! "
                    f"need={length_needed}, have={data_len}. Storing for next read..."
                )
                data_to_cache.needed_len = length_needed
                data_to_cache.data_len = data_len
                data_to_cache.data = data
                if CYNC_RAW:
                    logger.debug(f"{loop_lp} New data to cache: {data_to_cache}")
                break

            extracted_packet = data[:length_needed]
            data = data[length_needed:]
            await self.parse_packet(extracted_packet)
            if data and CYNC_RAW:
                logger.debug(f"{loop_lp} Remaining data to parse: {len(data)} bytes")

        self.read_cache.append(data_to_cache)
        # Keep only the last 10 entries if the cache exceeds 20
        if len(self.read_cache) > 20:
            self.read_cache = self.read_cache[-10:]
        if CYNC_RAW:
            logger.debug(
                f"{lp} END OF RAW READING of {len(raw_input)} bytes\n"
                f"BYTES: {raw_input}\n"
                f"HEX: {raw_input.hex(' ')}\n"
                f"INT: {bytes2list(raw_input)}\n\n"
            )

    async def parse_packet(self, data: bytes):
        """Parse what type of packet based on header (first 12 bytes)."""
        if len(data) < 5:
            # logger.warning(f"{self.lp} Packet too short to contain header: {data.hex(' ')}")
            return
        packet_header = data[:12]
        pkt_type = packet_header[0]

        # Calculate length based on protocol (multiplier * 256 + length)
        pkt_multiplier = packet_header[3] * 256
        packet_length = packet_header[4] + pkt_multiplier

        # queue_id = packet_header[5:10]
        # 4 bytes
        queue_id = packet_header[5:9]
        # bytes
        msg_id = packet_header[9:12]

        packet_data = data[12:] if len(data) > 12 else None
        lp = f"{self.lp}0x{pkt_type:02x}:"

        # Route to the appropriate handler
        if PacketBuilder.is_device_request(pkt_type):
            if self.allowed_to_connect is False:
                await self.can_connect()
            await self._dispatch_device_request(
                pkt_type, data, packet_data, queue_id, msg_id, packet_length, lp
            )
        elif PacketBuilder.is_app_request(pkt_type):
            if not self.is_app:
                logger.info(
                    f"{lp} Device has been identified as the Cync mobile app, enabling proxying to the Cync cloud for all App connections..."
                )
                self.is_app = True
                # This fires for any recognized app login version (0x10, 0x13,
                # ...), unlike mark_app_mesh_active which only fires on BTLE
                # mesh proximity - the app being on WiFi at all doesn't mean
                # it's physically near a device, so this is a distinct,
                # broader "app is active" signal (see g.mqtt_client's
                # mark_app_wifi_active).
                await g.mqtt_client.mark_app_wifi_active()
                await self.blackhole(True)
                # g.ncync_server.app_tcp_connections[self.ip_address] = g.ncync_server.tcp_connections.pop(self.ip_address)
                # # update app / node / tcp conn stats
                # g.ncync_server._update_app_stats()
                #
                # # always proxy apps, app mitm logging to file is configurable
                # # This way its easier to add factory reset devices to your account if you have network wide DNS redirection
                # # still working on a way to detect a device that is being provisioned, then we can auto-proxy so it will
                # # be added to the cloud device list, meaning a user with network-wide DNS redirection doesnt need
                # # to disable it to add new dvices
                # await self.start_mitm()
        else:
            logger.debug(
                f"{lp} sent UNKNOWN HEADER! Don't know how to respond! {data.hex(' ')}"
            )

    async def _handle_03_activation(self, raw_data: bytes, lp: str) -> None:
        """A factory-reset Wi-Fi device asking for an id and auth code.

        03 | 4B length | 03 | 00 06 | Wi-Fi MAC | ... | 32 hex chars | 00

        The cloud normally answers this. Without an answer the device repeats
        it every 15 seconds and never logs in. Protocol and fix by @jsandai,
        baudneo/cync-lan#63.
        """
        mac_len = int.from_bytes(raw_data[6:8], "big")
        wifi_mac = (
            raw_data[8 : 8 + mac_len].hex(":").upper() if mac_len == 6 else "unknown"
        )
        if self.mitm_mode:
            logger.debug(
                f"{lp} ACTIVATION request from Wi-Fi MAC {wifi_mac}, leaving it to the cloud"
            )
            return
        # The device only repeats these back in its login, which is not
        # checked. The id becomes the session's queue_id, so it has to be
        # unique among sessions; positive and non-zero like the cloud's own.
        in_use = {s.queue_id for s in g.ncync_server.tcp_connections.values() if s}
        device_id = bytes(4)
        while device_id == bytes(4) or device_id in in_use:
            device_id = (secrets.randbits(31)).to_bytes(4, "big")
        logger.info(
            f"{lp} ACTIVATION request from Wi-Fi MAC {wifi_mac} (first contact after "
            f"a factory reset), assigning id {device_id.hex(' ')}"
        )
        auth_code = secrets.token_hex(8).upper().encode()
        await self.write(PacketBuilder.build_03_ack(device_id, auth_code))

    async def _dispatch_device_request(
        self,
        pkt_type: int,
        raw_data: bytes,
        packet_data: Optional[bytes],
        queue_id: bytes,
        msg_id: bytes,
        packet_length: int,
        lp: str,
    ):
        """Routes device requests to their specific parsing logic."""
        if pkt_type == 0x03:
            await self._handle_03_activation(raw_data, lp)

        elif pkt_type == 0x23:
            self.queue_id = raw_data[6:10]
            self.tasks.dev_conn_watcher = asyncio.create_task(
                self.connection_watcher_task(ConnectionType.device),
                name=f"connection_watcher-{self.ip_address}",
            )
            logger.debug(
                f"{lp} Device IDENTIFICATION KEY: '{self.queue_id.hex(' ')}'\nRAW HEX: {raw_data.hex(' ')}"
            )
            if not self.mitm_mode:
                await self.write(PacketBuilder.build_23_ack())
                await asyncio.sleep(0.5)
                await self.send_a3()

        elif pkt_type == 0xC3:
            if not self.mitm_mode:
                logger.debug(f"{lp} CONNECTION REQUEST, replying...")
                await self.write(PacketBuilder.build_c3_ack())

        elif pkt_type == 0xD3:
            if not self.mitm_mode:
                await self.write(PacketBuilder.build_d3_ack())

        elif pkt_type == 0xA3:
            logger.debug(
                f"{lp} APP ANNOUNCEMENT packet: {packet_data.hex(' ') if packet_data else 'None'}"
            )
            if not self.mitm_mode:
                ack = PacketBuilder.build_a3_ack(queue_id, bytes(msg_id))
                await self.write(ack)

        elif pkt_type == 0x43:
            await self._handle_43_packet(packet_data, msg_id, packet_length, lp)

        elif pkt_type == 0x83:
            await self._handle_83_packet(
                packet_data, msg_id, packet_header=raw_data[:12], lp=lp
            )

        elif pkt_type == 0x73:
            await self._handle_73_mesh_control(packet_data, queue_id, msg_id, lp)

        elif pkt_type in (0xAB, 0x7B, 0x78):
            pass  # ACKs and other simple responses that don't require parsing or acknowledging receipt

    async def _handle_43_packet(
        self, packet_data: Optional[bytes], msg_id: bytes, packet_length: int, lp: str
    ):
        """Parses timestamps and broadcast status."""
        if packet_data:
            if packet_data[:2] == b"\xc7\x90":
                # --- Timestamp Parsing ---
                ts_idx = 3
                # Gross hack for versions 3.x - 4.x
                ts_end_idx = (
                    -2 if (self.version and 30000 <= self.version <= 40000) else -1
                )
                ts = packet_data[ts_idx:ts_end_idx]

                if ts:
                    ts_ascii = ts.decode("ascii", errors="replace")
                    if ts_ascii[-1] != "," and not ts_ascii[-1].isdigit():
                        ts_ascii = ts_ascii[:-1]

                    logger.debug(
                        f"{lp} Device sent TIMESTAMP -> {ts_ascii} - replying..."
                    )
                    self.device_timestamp = ts_ascii
                else:
                    logger.debug(
                        f"{lp} Could not decode timestamp from: {packet_data.hex(' ')}"
                    )

            else:
                # --- Broadcast Status Parsing ---
                # Status structs are always 19 bytes. A previous heuristic bumped this
                # to 20 whenever a 0x2e byte appeared anywhere in the packet, but that
                # byte is just an ordinary field value on some devices (e.g. an index/
                # marker byte), not a length indicator - confirmed via a real capture
                # of a 2-device broadcast where the flat 19-byte stride correctly
                # decoded both devices (matching their independently-reported 0x73
                # status) while the 0x2e heuristic silently dropped the second one.
                struct_len = 19
                extractions = []

                for i in range(0, packet_length, struct_len):
                    extracted = packet_data[i : i + struct_len]
                    if len(extracted) == struct_len:
                        status_struct = extracted[3:10]
                        status_struct += b"\x01"
                        extractions.append((extracted.hex(" "), list(status_struct)))

                if CYNC_RAW:
                    logger.debug(
                        f"{lp} Extracted data and STATUS struct => {extractions}"
                    )

        # Always ACK a 0x43 ping/status
        if not self.mitm_mode:
            ack = PacketBuilder.build_43_ack(bytes(msg_id))
            await self.write(ack)

    async def _handle_83_packet(
        self, packet_data: Optional[bytes], msg_id: bytes, packet_header: bytes, lp: str
    ):
        """Parses firmware info and 0x7e bound internal status streams."""
        if self.is_app:
            logger.debug(f"{lp} device is app, skipping packet...")
            return

        if not packet_data:
            logger.warning(f"{lp} packet with no data?????")

        else:
            # Unbound Firmware Packet
            if packet_data[0] == 0x00:
                try:
                    fw_type, fw_ver, fw_str = extract_firmware_dynamically(packet_data)
                    if fw_type == "device":
                        self.version, self.version_str = fw_ver, fw_str
                    else:
                        self.protocol_version, self.protocol_version_str = (
                            fw_ver,
                            fw_str,
                        )
                except Exception as e:
                    logger.debug(f"{lp} exception during firmware parsing: {e}")

            # 0x7e Bound Internal Status
            elif packet_data[0] == DATA_BOUNDARY:
                checksum = packet_data[-2]
                ctrl_bytes = packet_data[5:7]
                # inner_data = packet_data[6:-2]
                inner_data = packet_data[6:-2]
                calc_chksum = sum(inner_data) % 256

                if ctrl_bytes == b"\xfa\xdb" and packet_data[7] == 0x13:
                    await self._parse_83_device_state(
                        packet_data, checksum, calc_chksum, lp
                    )
                elif ctrl_bytes == b"\xf9\x52":
                    # Same full MeshInfo dump _handle_73_mesh_control already parses,
                    # just wrapped in a 0x83 outer packet instead of 0x73 - confirmed
                    # via a real capture (a full multi-device dump with recognizable
                    # dev_ids). send_ack=False: this function sends its own 0x83 ack
                    # unconditionally below regardless of branch, so the 0x73-specific
                    # mesh_status_ack would be the wrong format here and redundant.
                    end_bndry_idx = packet_data[1:].find(DATA_BOUNDARY) + 1
                    inner_struct = packet_data[1:end_bndry_idx]
                    await self._process_73_mesh_info(
                        inner_struct, self.queue_id, lp, send_ack=False
                    )
                elif ctrl_bytes == b"\xfa\xdb":
                    # Other fa db sub-types (packet_data[7] != 0x13) are DEVICE_STATUS
                    # ANNOUNCE frames whose payload isn't exactly the 19-byte single-
                    # device MeshLightStatus struct - packet_data[7] is the low byte of
                    # the little-endian payload-length field (0x13=19 for the common
                    # case), not a semantic sub-type tag. A non-0x13 value here most
                    # likely means a multi-struct bulk status dump (n*19 bytes), not an
                    # app-BTLE-connect event - confirmed via the app's own Frame/
                    # XlinkCommandCode wire format; no evidence tying this specifically
                    # to the app connecting was found in the decompiled app. Still
                    # benign/not actionable either way.
                    await g.mqtt_client.mark_app_mesh_active()
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} ctrl struct ({ctrl_bytes.hex(' ')} sub-type "
                            f"{packet_data[7]:#04x} // checksum valid: "
                            f"{checksum == calc_chksum}), safe to ignore\n\nHEX: "
                            f"{packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )
                elif ctrl_bytes == b"\xfa\xd9":
                    # seems to be some sort of bulk status msg. seen when updating devices firmware,
                    # it seemed to broadcast each devices percentage complete status
                    devices = []
                    try:
                        device_count = packet_data[9]
                        # Devices start at index 10, each block is 4 bytes
                        idx = 10
                        for _ in range(device_count):
                            dev_id = packet_data[idx]
                            sub_id = packet_data[idx + 1]
                            status_type = packet_data[idx + 2]
                            value = packet_data[idx + 3]
                            devices.append(
                                {
                                    "node_id": dev_id,
                                    "sub_id": sub_id,
                                    "type": status_type,
                                    "value": value,
                                }
                            )
                            idx += 4
                        return devices
                    except IndexError:
                        return []
                elif ctrl_bytes == b"\xfa\x8e":
                    # PASSTHROUGH_8E: a generic wrapper the app's own XlinkCommandCode
                    # table uses to relay ANY Telink BLE-mesh notification over the
                    # WiFi/hub link - confirmed legitimately fires on WiFi connection/
                    # RSSI/IP changes, OTA/firmware status pushes, mesh address/group/
                    # scene changes, and periodic RGB/mesh-status updates from devices
                    # in the mesh. Not specifically tied to HASS/MQTT reconnecting (no
                    # evidence found for that in the decompiled app); cync-lan's own
                    # reconnect/re-announce traffic incidentally triggering some of
                    # these relays is a more likely explanation for that correlation.
                    # Benign/expected either way, not actionable.
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} ctrl struct ({ctrl_bytes.hex(' ')} // checksum valid: "
                            f"{checksum == calc_chksum}), safe to ignore\n\nHEX: "
                            f"{packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )
                elif ctrl_bytes in (b"\xfa\xaf", b"\xfa\xf0"):
                    # fa af = MeshStatusProxyHeartbeatCommand's wire encoding (opcode
                    # 0xAF), a heartbeat toggling whether the phone app is acting as a
                    # BTLE-mesh-status proxy - confirmed via the app's own command
                    # class, not just a generic connect/disconnect signal.
                    # fa f0 = COMBO_CONTROL (opcode 0xF0), the same power/brightness/
                    # color "combo set" command used elsewhere in this codebase
                    # (_parse_83_device_state's 0xdb docstring). The app's own
                    # notification dispatcher has no handler registered for an
                    # incoming COMBO_CONTROL frame, so it's not something the
                    # reference client itself interprets as an announce-direction
                    # echo - most likely just relayed/passed-through mesh traffic that
                    # happens to co-occur with fa af bursts because both fire while the
                    # app is actively engaged with the hub, not because they're
                    # mechanically related.
                    # Both benign, not actionable; still useful as a coarse "app is
                    # active" signal even though the specific mechanism above isn't
                    # what was originally assumed.
                    await g.mqtt_client.mark_app_mesh_active()
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} ctrl struct ({ctrl_bytes.hex(' ')} // checksum valid: "
                            f"{checksum == calc_chksum}), safe to ignore\n\nHEX: "
                            f"{packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )
                elif try_resolve_telink_notification(packet_data):
                    # A relayed Telink mesh notification answering one of the
                    # 0x8E mesh-relay commands - e.g. the 0xE9 reply to
                    # query_device_time. Structurally unrelated to the
                    # Xlink/HDLC channel checked below; identified by the
                    # 0x11 0x02 vendor id rather than a 0x7E frame.
                    pass
                elif try_resolve_xlink_notification(packet_data):
                    # A legacy Xlink/Frame HDLC notification (see
                    # try_resolve_xlink_notification's docstring) - e.g. the
                    # hub-allocated scene_id/schedule_id response to
                    # create_scene()/create_schedule(). Structurally
                    # unrelated to this function's own 0x7E-bound-inner-data
                    # convention above; just happens to share the same
                    # leading 0x7E byte, which is why it lands here rather
                    # than a dedicated branch.
                    pass
                else:
                    if CYNC_RAW:
                        logger.warning(
                            f"{lp} UNKNOWN packet data (ctrl_bytes: {ctrl_bytes.hex(' ')} // checksum valid: "
                            f"{checksum == calc_chksum})\n\nHEX: {packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )
                    capture_unknown_packet(
                        lp, f"0x83 ctrl_bytes {ctrl_bytes.hex(' ')}", packet_data[1:-1]
                    )

        if not self.mitm_mode:
            await self.write(PacketBuilder.build_83_ack(msg_id))

    async def _parse_83_device_state(
        self,
        packet_data: bytes,
        checksum: int,
        calc_chksum: int,
        lp: str,
        from_pkt: str = "0x83",
    ):
        """Parse the fa db 13 internal-status struct.

        Confirmed against Telink's "Communication Protocol for Telink BLE Mesh
        Light APP" spec (AN-BLE-15120202-E3) - Cync's mesh firmware is built
        directly on Telink's BLE Mesh SDK, and this struct is Telink's documented
        MeshLightStatus notify payload (cmd=0xdb, VendorID=0x11 0x02) wrapped in
        Cync's own fa/13 outer marker. Byte-exact mapping verified against a real
        capture (dev_id 10, pow=1, bri=70): packet_data[16:19] == db 11 02 is
        Telink's [cmd, VendorID_lo, VendorID_hi]; packet_data[14] is Telink's
        "dup address" field (offset 6, == src address in Telink's documented
        non-encrypted mode - this project never enables Telink's mesh encryption).
        packet_data[19:25] are Telink's 6 LED PWM channel bytes (offsets 11-16),
        repurposed by Cync as flag/brightness/temp/RG rather than literal PWM:
        led1->recently_seen, led2->power, led3->brightness, led4->temperature,
        led5->red, led6->green. packet_data[25] (blue) isn't a Telink LED channel
        at all - it's Telink's first RESERVED byte (offset 17), repurposed by Cync
        to fit a 3rd color channel since Telink's demo struct only has 6 PWM slots.
        Telink's remaining reserved byte / ttc / hops fields (offsets 18-20) are
        present in the wire format but unused here.
        """
        if len(packet_data) < 26:
            raise ValueError("Packet too short for standard status update")
        try:
            dev_id = packet_data[14]
            recently_seen, power, bri, tmp, r, gr, b = struct.unpack(
                ">BBBBBBB", packet_data[19:26]
            )
            parsed_state = EntityState(
                **{
                    "name": "",
                    "dev_id": dev_id,
                    "recently_seen": recently_seen,
                    "power": power,
                    "brightness": bri,
                    "temperature": tmp,
                    "red": r,
                    "green": gr,
                    "blue": b,
                }
            )
        except struct.error as e:
            logger.error(f"{lp} Failed to unpack status packet: {e}")
            return

        cync_device: CyncDevice = g.ncync_server.node_devices.get(dev_id)
        if not cync_device:
            # dev_id is likely a Cync room/group pseudo-ID (not exported as a controllable
            # device), broadcast by every physical device in the mesh on each status update.
            # Expected/benign, not actionable -> debug, not warning.
            logger.debug(
                f"{lp} Received internal STATUS for unknown device [group/room?, safe to ignore]: {parsed_state}"
            )
            return
        cync_device.relay_source = self

        if (
            cync_device.metadata
            and cync_device.metadata.type == DeviceClassification.SENSOR
        ):
            # Standalone motion sensor: recently_seen carries the actual trigger flag
            # for this device type (confirmed via a real capture), not staleness -
            # route through the dedicated path instead of handle_entity_update.
            logger.debug(
                f"{lp} Motion STATUS for {cync_device.name}: {bool(recently_seen)}"
            )
            await cync_device.handle_motion_update(
                bool(recently_seen), from_pkt=from_pkt
            )
            return

        if cync_device.type in MULTI_ENDPOINT_TYPES:
            if cync_device.type == 67:
                # bri used as bitmask
                for e_state_ in cync_device.entities.values():
                    bit_shift = e_state_.sub_id - 1
                    e_state_.power = (
                        1 if (parsed_state.brightness & (1 << bit_shift)) else 0
                    )
                    e_state_.recently_seen = recently_seen
                    logger.debug(f"{lp} Internal STATUS for {e_state_}")
                    await cync_device.handle_entity_update(
                        e_state_, from_pkt=from_pkt, bridge=self
                    )
        else:
            parsed_state.name = cync_device.name
            logger.debug(f"{lp} Internal STATUS for {parsed_state}")
            await cync_device.handle_entity_update(
                parsed_state, from_pkt=from_pkt, bridge=self
            )

        # Checksum Stream Logic, the LED light controller sends 0x83 in a stream of data with checksum mismatches
        # if list(packet_data[9:12]) == [17, 17, 17]:
        #     if self.first_83_packet_checksum is None:
        #         self.first_83_packet_checksum = checksum
        #         if calc_chksum != checksum:
        #             logger.warning(
        #                 f"{lp} [LED Controller?] Checksum mismatch in INITIAL STATUS STREAM - FIRST packet data [safe to ignore]..."
        #             )
        #     else:
        #         if checksum == self.first_83_packet_checksum:
        #             calc_chksum = self.first_83_packet_checksum
        #         else:
        #             self.first_83_packet_checksum = None
        #
        # if calc_chksum != checksum:
        #     pass

    async def _handle_73_mesh_control(
        self, packet_data: Optional[bytes], queue_id: bytes, msg_id: bytes, lp: str
    ):
        """Parses mesh info arrays and fires callbacks for control acknowledgements."""
        if self.is_app:
            logger.debug(f"{lp} device is app, skipping packet...")
            return

        if not packet_data:
            logger.warning(f"{lp} packet with no data?!?")
        else:
            if packet_data[0] == DATA_BOUNDARY:
                ctrl_bytes = packet_data[5:7]
                end_bndry_idx = packet_data[1:].find(DATA_BOUNDARY) + 1
                inner_struct = packet_data[1:end_bndry_idx]

                if ctrl_bytes == b"\xf9\x52":
                    await self._process_73_mesh_info(inner_struct, queue_id, lp)

                elif ctrl_bytes == b"\xfa\xdb" and packet_data[7] == 0x13:
                    # Same real single-device internal status struct _handle_83_packet
                    # already parses, just delivered wrapped in a 0x73 outer packet
                    # instead of 0x83 - confirmed via a real capture (dev_id decoded
                    # to a known device with sensible power/brightness values). This
                    # had no handling here at all before, silently discarding every
                    # status update sent this way (a substantial volume - 1800+ in one
                    # capture session).
                    checksum = packet_data[-2]
                    inner_data = packet_data[6:-2]
                    calc_chksum = sum(inner_data) % 256
                    await self._parse_83_device_state(
                        packet_data, checksum, calc_chksum, lp, from_pkt="0x73"
                    )

                elif ctrl_bytes == b"\xfa\x54" and len(packet_data) >= 16:
                    # Built-in occupancy sensor telemetry from a motion-capable
                    # light/switch (types 37/49/56), distinct from both the
                    # standalone-sensor fa db 13 format and the mesh-wide broadcasts.
                    # Confirmed via a real capture: single-device (not mesh-broadcast,
                    # unlike everything else observed this session), dev_id at offset
                    # 9 (self-reporting), trigger flag at offset 15 toggling in step
                    # with real foot traffic over a multi-hour window.
                    motion_dev_id = packet_data[9]
                    motion_flag = bool(packet_data[15])
                    motion_device = g.ncync_server.node_devices.get(motion_dev_id)
                    if motion_device and motion_device.has_motion_sensor:
                        motion_device.relay_source = self
                        logger.debug(
                            f"{lp} Motion STATUS for {motion_device.name}: {motion_flag}"
                        )
                        await motion_device.handle_motion_update(
                            motion_flag, from_pkt="0x73"
                        )
                    else:
                        capture_unknown_packet(
                            lp,
                            f"0x73 ctrl_bytes fa 54 (dev_id {motion_dev_id} unrecognized)",
                            packet_data[1:-1],
                        )

                elif ctrl_bytes[0] == 0xF9 and ctrl_bytes[1] in (
                    0xD0,
                    0xD2,
                    0xF0,
                    0xE2,
                ):
                    # Handle Callbacks for control messages
                    ctrl_msg_id = packet_data[1]
                    success = packet_data[7] == 1
                    msg = self.messages.control.pop(ctrl_msg_id, None)

                    if success and msg:
                        if callable(msg.callback):
                            await msg.callback()
                        else:
                            await msg.callback
                        # logger.debug(f"{lp} Received a command success reply: {msg}")
                    elif success and not msg:
                        logger.debug(
                            f"{lp} CONTROL packet ACK callback NOT found for msg ID: {ctrl_msg_id}"
                        )

                elif ctrl_bytes == b"\xf9\xaf":
                    # Device confirmation of our 0xF8/0xAF mesh-status-ack.  The
                    # server sends "f8 af 02 00 af 01" after each MeshInfo page;
                    # the device echoes back "f9 af 01 00 00" to acknowledge it.
                    # packet_data[7] == 0x01 means the device accepted the ack
                    # successfully.  Nothing actionable beyond logging; the outer
                    # 0x78 ack is sent unconditionally at the end of this handler.
                    if CYNC_RAW:
                        success = packet_data[7] == 1
                        logger.debug(
                            f"{lp} Mesh-status-ack confirmation (f9 af) received, "
                            f"success={success}\nHEX: {packet_data[1:-1].hex(' ')}\n"
                            f"INT: {list(packet_data[1:-1])}"
                        )

                elif ctrl_bytes == b"\xfa\x8e":
                    if packet_data[1] == 0x00:
                        try:
                            fw_type, fw_ver, fw_str = extract_firmware_dynamically(
                                packet_data[1:-1]
                            )
                            if fw_type == "device":
                                self.version, self.version_str = fw_ver, fw_str
                            else:
                                self.protocol_version, self.protocol_version_str = (
                                    fw_ver,
                                    fw_str,
                                )
                        except Exception as e:
                            logger.debug(f"{lp} Exception during firmware parsing: {e}")

                elif ctrl_bytes == b"\xfa\xd9":
                    # Same bulk per-device status struct the 0x83 handler already
                    # recognises (see its fa d9 branch: seen alongside firmware
                    # updates, one 4-byte block per device). Arrives here on the
                    # 0x73 wrapper - 180 of these landed in unsupported_devices.log
                    # as "unknown". Nothing consumes it, so debug-only.
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} bulk status (fa d9), safe to ignore\n\n"
                            f"HEX: {packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )

                elif ctrl_bytes == b"\xf9\x8e":
                    # Same PASSTHROUGH_8E family as fa 8e above, just carrying a
                    # payload that isn't a firmware string (packet_data[1] != 0x00
                    # in every capture seen so far). Confirmed via the decompiled
                    # app: XlinkCommandCode keys 0x8E by byte value regardless of
                    # the fa/f9 prefix, and the app's own dispatcher routes it to
                    # XlinkPassthroughNotificationParser - the same generic Telink
                    # mesh-relay handler as fa 8e, not a command-result/ack parser.
                    # Benign/expected, not actionable.
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} Passthrough (f9 8e) notification, safe to ignore\n\n"
                            f"HEX: {packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )

                elif try_resolve_telink_notification(packet_data):
                    # A relayed Telink mesh notification answering one of the
                    # 0x8E mesh-relay commands - e.g. the 0xE9 reply to
                    # query_device_time. Structurally unrelated to the
                    # Xlink/HDLC channel checked below; identified by the
                    # 0x11 0x02 vendor id rather than a 0x7E frame.
                    pass
                elif try_resolve_xlink_notification(packet_data):
                    # See the identical branch in _handle_83_packet - a
                    # legacy Xlink/Frame HDLC notification landed here
                    # instead (same 0x7E-bound outer wrapper, unrelated
                    # inner format).
                    pass
                else:
                    # Unlike _handle_83_packet, this had no catch-all at all - an
                    # unrecognized 0x73 ctrl_bytes pattern was previously silently
                    # dropped with zero logging.
                    if CYNC_RAW:
                        logger.debug(
                            f"{lp} UNKNOWN 0x73 ctrl_bytes: {ctrl_bytes.hex(' ')}\n\n"
                            f"HEX: {packet_data[1:-1].hex(' ')}\nINT: {list(packet_data[1:-1])}"
                        )
                    capture_unknown_packet(
                        lp, f"0x73 ctrl_bytes {ctrl_bytes.hex(' ')}", packet_data[1:-1]
                    )

        if not self.mitm_mode:
            # logger.debug(f"DBG>>>> Queue ID = {queue_id.hex(' ')}")
            await self.write(PacketBuilder.build_73_ack(self.queue_id, msg_id))

    async def _process_73_mesh_info(
        self, inner_struct: bytes, queue_id: bytes, lp: str, send_ack: bool = True
    ):
        """Handles the 24-byte paginated mesh info loop.

        send_ack=False when called for a MeshInfo dump delivered via 0x83 instead of
        0x73 (same f9 52 ctrl_bytes/inner structure, different outer wrapper) - the
        0x73-specific mesh_status_ack would be the wrong ack format there, and
        _handle_83_packet already sends its own ack for every 0x83 packet regardless.
        """
        if len(inner_struct) < 15:
            return

        minfo_start_idx = 14
        minfo_length = 24
        if inner_struct[minfo_start_idx] == 0x00:
            minfo_start_idx += 1
        if inner_struct[minfo_start_idx] == 0x00:
            logger.error(
                f"{lp}mesh: dev_id is 0 when using index: {minfo_start_idx}, skipping..."
            )
            return

        packet_devices = inner_struct[8]
        total_devices = inner_struct[12]
        is_new_sequence = getattr(self, "_mesh_expected", 0) == 0 or getattr(
            self, "_mesh_received", 0
        ) >= getattr(self, "_mesh_expected", 0)
        if is_new_sequence:
            self._mesh_expected = total_devices
            self._mesh_received = 0
            logger.debug(
                f"{lp} Starting new MeshInfo parsing sequence. Expecting {total_devices} total devices."
            )
        self._mesh_received += packet_devices

        loop_num = 0
        i = minfo_start_idx
        while i < len(inner_struct):
            loop_num += 1
            mesh_dev_struct = inner_struct[i : i + minfo_length]
            if len(mesh_dev_struct) < minfo_length:
                break

            # The address is 16-bit little-endian, not one byte: the app reads
            # it as `DataBytes.d(0)` and wraps it in MeshAddress, which is
            # `base_address | (element_id << 8)` (MeshAddress.Companion.a(),
            # base 1-254, element 0-126, 0 meaning "no sub-element").
            #
            # Reading only the low byte is correct for every device seen so
            # far, because they all carry element 0 - but it is correct by
            # luck rather than by construction, and a multi-gang device using
            # the high byte would silently collapse all of its gangs onto one
            # id. Parse the whole field so that case is visible instead.
            dev_id = mesh_dev_struct[0]
            element_id = mesh_dev_struct[1]
            entry_len = minfo_length

            if dev_id == 0:
                # When a bridge reports more devices (packet_devices) than the true
                # mesh total, it's folding in duplicate BTLE relay-path observations
                # of the same device, and at least one relay path's entry is 1 byte
                # longer/shorter than the normal 24-byte struct. That desyncs every
                # following slot in the fixed-stride loop, producing a spurious
                # dev_id=0 (reading a neighboring entry's leading zero byte instead
                # of the real dev_id). Try shifting by +/-1 byte; if that lands on a
                # recognized device, adopt the correction and keep going from there.
                for shift in (1, -1):
                    if i + shift < minfo_start_idx:
                        continue
                    shifted = inner_struct[i + shift : i + shift + minfo_length]
                    if (
                        len(shifted) == minfo_length
                        and shifted[0] in g.ncync_server.node_devices
                    ):
                        logger.debug(
                            f"{lp}mesh: resynced at loop_num={loop_num} via "
                            f"{shift:+d} byte shift (dev_id 0 -> {shifted[0]})"
                        )
                        mesh_dev_struct = shifted
                        dev_id = shifted[0]
                        element_id = shifted[1]
                        entry_len = minfo_length + shift
                        break

            if element_id:
                # Never observed on this hardware. Log it rather than truncate
                # silently - the reading below is the parent device's, so the
                # per-gang detail is being dropped, and that should be visible
                # to whoever first meets a device that uses it.
                logger.warning(
                    f"{lp}mesh: device {dev_id} reported sub-element "
                    f"{element_id} (full address "
                    f"0x{dev_id | (element_id << 8):04x}). Per-element "
                    "addressing is not implemented; reporting this entry "
                    "against the parent device. Please open an issue with "
                    "your device model - this needs real hardware to finish."
                )

            dev_type_id = mesh_dev_struct[2]
            dev_state, dev_bri, dev_tmp = (
                mesh_dev_struct[8],
                mesh_dev_struct[12],
                mesh_dev_struct[16],
            )
            dev_r, dev_g, dev_b = mesh_dev_struct[20:23]

            if dev_state == 0 and dev_bri > 0:
                dev_bri = 0

            node_repr: Optional["CyncDevice"] = g.ncync_server.node_devices.get(dev_id)
            capture_unsupported_device(
                lp, dev_id, from_pkt="0x73", ctrl_bytes=b"\xf9\x52", raw=mesh_dev_struct
            )
            if node_repr:
                dev_name = node_repr.name
                node_repr.relay_source = self
                if loop_num == 1 and is_new_sequence:
                    # Only the first entry of the FIRST page of a fresh MeshInfo
                    # sequence is the device announcing itself. MeshInfo is
                    # paginated (see is_new_sequence above); loop_num resets to 1
                    # on every subsequent page too, but that page's first entry is
                    # just whatever device the firmware happened to list first, not
                    # necessarily self - checking identity against it produced
                    # spurious "node_id MISMATCH" warnings.
                    # byte 3 (idx 2) is a device type byte but,
                    # it only reports on the first item (itself)
                    # convert to int, and it is the same as deviceType from cloud.
                    if not self.node:
                        self.node = node_repr
                        self.node.tcp_session = self
                        self.name = node_repr.name
                        self.lp = f"{self.ip_address}[{self.node.id}]:"
                        logger.debug(
                            f"{self.lp}0x73: Setting TCP Node ID to: {self.node.id}"
                        )
                        # dynamically add the MITM mode button for nodes that are connected via TCP
                        self.mitm_button_added = True
                        await g.mqtt_client.add_mitm_button(node_repr)
                        # check mqtt mitm button retain state
                        #
                        # Offloaded: the MQTT implementation of this opens
                        # its own blocking broker connection and spins a
                        # sync wait loop for up to 3 seconds. This is the
                        # inbound packet parser, so calling it inline froze
                        # the event loop mid-parse - no other device's
                        # traffic could be read for the duration, and the
                        # stall repeated for every device that identified
                        # itself over a fresh connection.
                        payload = await asyncio.get_running_loop().run_in_executor(
                            None,
                            g.mqtt_client.get_startup_topic_state_sync,
                            f"{g.mqtt_client.topic}/status/{node_repr.home_id}-{node_repr.id}/mitm",
                        )
                        if payload is not None:
                            # Find the TCP device instance and trigger start/stop
                            tcp_pool = g.ncync_server.get_dev_tcp_pool_sync()
                            for tcp_dev in tcp_pool:
                                if tcp_dev.node:
                                    if tcp_dev.node.id == self.node.id:
                                        if payload.upper() == "ON":
                                            await tcp_dev.start_mitm()

                    elif self.node:
                        if self.mitm_button_added is False:
                            self.mitm_button_added = True
                            await g.mqtt_client.add_mitm_button(node_repr)
                        # NOTE: previously compared self.node.id against dev_id here
                        # and warned on mismatch, on the assumption that a fresh
                        # MeshInfo sequence's first entry is always the requesting
                        # device announcing itself. Confirmed false via repeated
                        # captures: specific bridges consistently report the same
                        # "wrong" first entry across entirely different reconnect
                        # sessions (e.g. bridge 239 always reports 24 first,
                        # bridge 252 always reports 1), meaning entry order is
                        # fixed per-bridge and unrelated to who's asking. There is
                        # no reliable identity signal here, so nothing to check.
                    lp = f"{self.lp}0x73:"
                    if dev_type_id:
                        self.device_type_id = dev_type_id
                    self.name = dev_name

                if node_repr.type in MULTI_ENDPOINT_TYPES:
                    if node_repr.type == 67:
                        # bri byte is a bitmask for on/off state of endpoints
                        # since we know the state of up to 8 endpoints at once, parse them all
                        for e_state_ in node_repr.entities.values():
                            bit_shift = e_state_.sub_id - 1
                            e_state_.power = 1 if (dev_bri & (1 << bit_shift)) else 0
                            e_state_.recently_seen = 1
                            logger.debug(
                                f"{lp} MeshInfo for {node_repr.name} - {e_state_}"
                            )
                            await node_repr.handle_entity_update(
                                e_state_,
                                from_pkt="0x73",
                                bridge=self,
                            )
                else:
                    # Standard single endpoint
                    e_state = EntityState(
                        name=node_repr.name,
                        dev_id=dev_id,
                        power=dev_state,
                        brightness=dev_bri,
                        temperature=dev_tmp,
                        red=dev_r,
                        green=dev_g,
                        blue=dev_b,
                    )
                    logger.debug(f"{lp} MeshInfo for {e_state}")
                    await node_repr.handle_entity_update(
                        e_state,
                        from_pkt="0x73",
                        bridge=self,
                    )

            else:
                # MeshInfo is asked for on a timer, and a device that never makes
                # it into the config - a neighbour's, or one removed from the
                # account - is in every reply. Each report can lead to a cloud
                # export, so stop after a few per connection.
                sightings = self._unknown_mesh_ids.get(dev_id, 0) + 1
                self._unknown_mesh_ids[dev_id] = sightings
                if sightings <= MAX_UNKNOWN_DEVICE_REPORTS:
                    logger.warning(
                        f"{lp} Received MeshInfo for unknown device ID: "
                        f"{dev_id} -> You need to export a new config file from the cloud!"
                    )
                    if g.mqtt_client:
                        g.mqtt_client.report_unknown_device_id(dev_id)

            i += entry_len

        if send_ack and not self.mitm_mode:
            mesh_ack = PacketBuilder.build_mesh_status_ack(self.queue_id)
            await self.write(mesh_ack)

        if getattr(self, "_mesh_received", 0) >= getattr(self, "_mesh_expected", 0):
            self._mesh_expected = 0
            self._mesh_received = 0

    async def ask_for_mesh_info(self):
        """
        Ask the device for mesh info. As far as I can tell, this will return whatever
        devices are connected to the device you are querying. It may also trigger
        the device to send its own status packet.
        """
        lp = f"{self.lp}"
        if self.observe_only is True:
            logger.debug(
                f"{lp} MITM capture mode active, not writing to the Cync TCP device..."
            )
            return
        if len(self.queue_id) != 4:
            logger.warning(
                f"{lp} queue_id is not initialized, skipping mesh info request"
            )
            return
        mesh_info_data = PacketBuilder.build_mesh_info_request(self.queue_id)
        _rdmsg = ""
        if CYNC_RAW is True:
            _rdmsg = f"\nBYTES: {mesh_info_data}\nHEX: {mesh_info_data.hex(' ')}\nINT: {bytes2list(mesh_info_data)}"
        logger.debug(f"{lp} Requesting ALL device(s) MeshInfo{_rdmsg}")
        try:
            await self.write(mesh_info_data)
        except TimeoutError as to_exc:
            logger.error(
                f"{lp} Requesting ALL device(s) status timed out, likely powered off"
            )
            raise to_exc
        except Exception as e:
            logger.error(f"{lp} EXCEPTION: {e}", exc_info=True)

    async def send_a3(self):
        """
        The device will not be controllable until this messagee is sent,
        we also request the known BTLE mesh device ID's and state
        """
        # random 2 bytes + padded byte
        rand_bytes = self.xa3_msg_id = random.getrandbits(16).to_bytes(2, "big")
        rand_bytes += bytes([0x00])
        if len(self.queue_id) != 4:
            logger.warning(
                f"{self.lp} queue_id is not initialized, skipping 0xA3 control request"
            )
            return
        a3_packet = PacketBuilder.build_a3_control_request(self.queue_id, rand_bytes)
        logger.debug(f"{self.lp} Sending 0xA3 (want to control) packet...")
        await self.write(a3_packet)
        self.ready_to_control = True
        self.xa3_msg_id += random.getrandbits(8).to_bytes(1, "big")
        # send mesh info request
        await asyncio.sleep(1.5)
        await self.ask_for_mesh_info()
        self.start_mesh_refresh()

    def start_mesh_refresh(self) -> None:
        """Ask for mesh info again every CYNC_MESH_REFRESH_SECS (0 = never).

        Bridges push status changes, including the stale flag that marks a
        dead device offline, only for about three minutes after being asked
        for mesh info. Asking only on connect meant a bulb switched off at the
        wall later than that stayed on in Home Assistant for good. Found and
        measured by @crdson93 (baudneo/cync-lan#39, #43): 0 of 8 bulbs went
        offline without the refresh, 20 of 20 with it at 90 seconds.
        """
        interval = g.env.mesh_refresh_secs
        old = self.tasks.mesh_refresh
        if old is not None and not old.done():
            old.cancel()
            self.tasks.mesh_refresh = None
        if interval <= 0:
            return
        self.tasks.mesh_refresh = asyncio.create_task(
            self._mesh_refresh_task(interval), name=f"mesh_refresh-{self.ip_address}"
        )

    async def _mesh_refresh_task(self, interval: float) -> None:
        while True:
            await asyncio.sleep(interval)
            if self.is_closed():
                return
            # ask_for_mesh_info() stays silent in capture mode by itself, and
            # has already logged a timeout. One failed write is no reason to
            # stop asking a bridge that may well still be there.
            with contextlib.suppress(TimeoutError):
                await self.ask_for_mesh_info()

    async def connection_watcher_task(self, conn_type: ConnectionType):
        """Go through the callback queue and remove any callbacks that are older than 5 minutes"""
        lp = f"{self.lp}conn_watch:"
        logger.debug(f"{lp} Starting background {conn_type.value} task")
        # most devices send a d3 ping every 20 seconds if no other data has come through
        threshold = 22.5
        delay_seconds = 5
        if not self.is_app:
            return
        try:
            while True:
                await asyncio.sleep(delay_seconds)
                now = time.time()
                lp = f"{self.lp}conn_watch:"
                if conn_type in (ConnectionType.device, ConnectionType.app):
                    name = self.tasks.dev_conn_watcher.get_name()
                    last_packet_ts = self.dev_last_packet_ts
                elif conn_type == ConnectionType.proxy:
                    name = self.tasks.proxy_conn_watcher.get_name()
                    last_packet_ts = self.proxy_last_packet_ts
                    threshold = 40
                if last_packet_ts:
                    elapsed = now - last_packet_ts
                    if elapsed > threshold:
                        logger.debug(
                            f"{lp} This {conn_type.value} connection hasnt received any data in "
                            f"{elapsed:.1f} seconds, closing..."
                        )
                        task = (
                            self.close
                            if conn_type in (ConnectionType.device, ConnectionType.app)
                            else self.stop_proxy
                        )
                        asyncio.create_task(task())
                        break

        except asyncio.CancelledError:
            logger.debug(f"{lp} Task {name} CANCELLED cleanly, re-raising")
            raise
        except Exception as e:
            logger.error(f"{lp} Unexpected crash: {e}", exc_info=True)

        logger.info(f"{lp} FINISHED")

    async def callback_cleanup_task(self):
        """Go through the callback queue and remove any callbacks that are older than 5 minutes"""
        lp = f"{self.lp}callback_clean:"
        name = self.tasks.callback_cleanup.get_name()
        logger.debug(f"{lp} Starting background task: {name}")
        delay_mins = 5
        delay_seconds = delay_mins * 60

        try:
            while True:
                await asyncio.sleep(delay_seconds)
                if self.observe_only is True:
                    return
                lp = f"{self.lp}callback_clean:"
                now = time.time()
                current_keys = list(self.messages.control.keys())
                logger.info(
                    f"{lp} there are {len(current_keys)} control messages to check"
                ) if len(current_keys) else None
                for ctrl_msg_id in current_keys:
                    ctrl_msg = self.messages.control.get(ctrl_msg_id)
                    if not ctrl_msg:
                        continue

                    timeout = ctrl_msg.sent_at + delay_seconds
                    if now > timeout:
                        logger.info(f"{lp} Removing STALE {ctrl_msg}")
                        ctrl_msg.callback = None
                        self.messages.control.pop(ctrl_msg_id, None)

            logger.info(f"{lp} the while true loop has exited")

        except asyncio.CancelledError:
            logger.debug(f"{lp} Task {name} CANCELLED cleanly, re-raising")
            raise
        except Exception as e:
            logger.error(f"{lp} Unexpected crash: {e}", exc_info=True)
        logger.info(f"{lp} FINISHED")

    async def receive_task(self):
        """Receive data from the device and respond to it. This is the main task for the device."""
        lp = f"{self.lp}rcv data:"
        started_at = time.time()
        name = self.tasks.receive.get_name()
        logger.debug(f"{lp} receive_task CALLED") if CYNC_RAW is True else None
        try:
            while True:
                try:
                    data: bytes = await self.read()
                    lp = f"{self.lp}rcv data:"
                    if data is False:
                        logger.debug(
                            f"{lp} read() returned False, exiting {name} "
                            f"(started at: {datetime.datetime.fromtimestamp(started_at)})..."
                        )
                        # A reconnect can swap a new socket into this session (#22)
                        owns_session = self.tasks.receive is asyncio.current_task()
                        if owns_session and not self.is_closed():
                            asyncio.create_task(self.close())
                        break
                    if not data:
                        await asyncio.sleep(0)
                        continue
                    await self.parse_raw_data(data)

                except Exception as e:
                    logger.error(
                        f"{lp} Exception in task {name} LOOP: {e}", exc_info=True
                    )
                    asyncio.create_task(self.close())
                    break
        except asyncio.CancelledError:
            logger.debug(f"{lp} Task {name} CANCELLED cleanly, re-raising...")
            raise

        logger.debug(f"{lp} {name} FINISHED")

    async def read(self, chunk: Optional[int] = None):
        """Read data from the device if there is an open connection"""
        lp = f"{self.lp}read:"
        if self.is_closed() is True:
            logger.debug(f"{lp} Device is closing/closed, exiting read()...")
            return False
        else:
            if chunk is None:
                chunk = STREAM_CHUNK_SIZE
            async with self.read_lock:
                if self.reader:
                    if not self.reader.at_eof():
                        try:
                            raw_data = await self.reader.read(chunk)
                        except Exception as read_exc:
                            logger.error(f"{lp} Base EXCEPTION: {read_exc}")
                            return False
                        else:
                            return raw_data
                    else:
                        logger.debug(
                            f"{lp} reader is at EOF, setting read socket to None..."
                        )
                        self.reader = None
                else:
                    logger.debug(
                        f"{lp} reader is None/empty -> {self.reader = } // TYPE: {type(self.reader)}"
                    )
                    return False

    async def write(self, data: bytes, broadcast: bool = False) -> Optional[bool]:
        """
        Write data to the device if there is an open connection

        :param data: The raw binary data to write to the device
        :param broadcast: If True, write to all TCP devices connected to the server
        """
        if not isinstance(data, bytes):
            raise ValueError(f"Data must be bytes, not type: {type(data)}")
        if self.is_closed():
            logger.debug(f"{self.lp} Device is closing/closed, can't write data")
        else:
            if self.writer is not None:
                async with self.write_lock:
                    # if broadcast is True:inner_struct__
                    #     # replace queue id with the sending device's queue id
                    #     new_data = bytes2list(data)
                    #     new_data[5:9] = dev.queue_id
                    #     data = bytes(new_data)

                    # check if the underlying writer is closing
                    if self._writer.is_closing():
                        if self.is_closed() is False:
                            # this is probably a connection that was closed by the device (turned off), delete it
                            logger.warning(
                                f"{self.lp} underlying writer is closing but, "
                                f"the device itself hasn't called close(). The device probably "
                                f"dropped the connection (lost power). Removing {self.ip_address}"
                            )
                            # None when a concurrent write already removed it (#20)
                            off_dev = await g.ncync_server.remove_tcp_device(self)
                            if off_dev is not None:
                                asyncio.create_task(off_dev.close())

                        else:
                            logger.debug(
                                f"{self.lp} TCP device is closing, not writing data... "
                            )
                    else:
                        self.writer.write(data)
                        # logger.debug(f"{dev.lp} writing data -> {data}")
                        try:
                            await asyncio.wait_for(self.writer.drain(), timeout=2.0)
                        except TimeoutError as to_exc:
                            logger.error(
                                f"{self.lp} writing data to the device timed out, likely powered off"
                            )
                            raise to_exc
                        else:
                            return True
            else:
                logger.warning(f"{self.lp} writer is None, can't write data!")
            return None

    async def close(self, remove_mitm_button: bool = True):
        lp = f"{self.ip_address}:close:"
        logger.debug(f"{lp} Cancelling device tasks...")
        try:
            self.closing = True
            await self.tasks.cancel_all()
        except Exception as e:
            logger.exception(f"{lp} Exception during device task .cancel_all(): {e}")
        # The cloud relay is not among the tasks cancel_all() iterates, so it
        # outlived every close(). The cloud kept a live connection for a device
        # that was gone and went on routing app commands into it - lost, or
        # delivered only once the device reconnected - and the first packet it
        # relayed hit the writer nulled below ("Error in cloud proxy:
        # 'NoneType' object has no attribute 'write'"), which then switched
        # passthrough off as if the cloud had died. Proxy-alt/cync-lan-lib#24.
        #
        # stop_proxy() leaves mitm_mode and passthrough alone, so a reconnect
        # through existing_init() opens a fresh relay for the new handshake.
        try:
            await self.stop_proxy()
        except Exception as e:
            logger.exception(f"{lp} Exception stopping the cloud relay: {e}")
        try:
            if self.writer:
                async with self.write_lock:
                    self.writer.close()
                    task = self.writer.wait_closed()
                    await asyncio.wait_for(task, 3.0)
        except (AttributeError, TimeoutError):
            pass
        except Exception as e:
            logger.debug(f"{lp}writer: EXCEPTION: {e}")
        finally:
            self.writer = None

        try:
            if self.reader:
                async with self.read_lock:
                    self.reader.feed_eof()
                    await asyncio.sleep(0.03)
        except AttributeError:
            pass
        except Exception as e:
            logger.exception(f"{lp}reader: EXCEPTION: {e}")
        finally:
            self.reader = None

        if self.node and self.node.online:
            # This TCP session ending is the single most direct, authoritative
            # signal available for THIS device's own availability - it owns this
            # connection (unlike a BTLE-mesh-relayed device, whose presence is
            # inferred from another device's relayed status broadcasts). Every
            # call path that reaches close() already represents this device
            # actually being gone (lost power, network drop, a deliberate
            # reconnect-forcing cycle like MITM mode toggling) - previously this
            # was never propagated to CyncDevice.online at all, so a device that
            # simply stopped appearing in any mesh broadcast (rather than being
            # reported WITH a stale/"not recently seen" flag) stayed marked
            # online/available forever, showing stale last-known state. See
            # write()'s own "device probably dropped the connection (lost
            # power)" detection above for the clearest real-world case this
            # was missing. Deliberate reconnects (MITM mode) briefly flip this
            # to offline too - honest, not a regression: entity-unavailable
            # (silver) means reflecting real connection state, not hiding a
            # brief, real disconnect/reconnect cycle. handle_entity_update()
            # flips it back to online the moment fresh state arrives.
            logger.info(
                f"{lp} TCP session ending - marking device '{self.node.name}' "
                f"(ID: {self.node.id}) OFFLINE."
            )
            self.node.online = False

        if self.node and remove_mitm_button:
            await g.mqtt_client.remove_mitm_button(self.node)
        self.closing = False
        self._closed = True
        if self.ip_address in g.ncync_server.tcp_connections:
            # check if states match
            g_dev = g.ncync_server.tcp_connections.pop(self.ip_address)
            state_closing = self.closing == g_dev.closing
            state_closed = self._closed == g_dev.closed
            if state_closed is False or state_closing is False:
                logger.debug(
                    f"{lp} There is a mismatch between states in the global "
                    f"device and this device: closed: {state_closed} | "
                    f"closing: {state_closing}, replacing..."
                )
                del g_dev
                g.ncync_server.tcp_connections[self.ip_address] = self
            elif g_dev != self:
                logger.debug(
                    f"{lp} There is a python object mismatch between the global device and this one..."
                )
                del g_dev
                g.ncync_server.tcp_connections[self.ip_address] = self
            else:
                g.ncync_server.tcp_connections[self.ip_address] = g_dev

        if not self.is_app:
            # The pool just shrank, so votes already cast may now be enough.
            g.ncync_server.revote_offline()

    @property
    def reader(self):
        return self._reader

    @reader.setter
    def reader(self, value: asyncio.StreamReader):
        self._reader = value

    @property
    def writer(self):
        return self._writer

    @writer.setter
    def writer(self, value: asyncio.StreamWriter):
        self._writer = value

    @property
    def closing(self):
        return self._closing

    @closing.setter
    def closing(self, value: bool):
        self._closing = value

    @property
    def closed(self):
        return self._closed

    @closed.setter
    def closed(self, value: bool):
        self._closed = value

    def is_closed(self):
        if self.closed or self.closing:
            return True
        return False
