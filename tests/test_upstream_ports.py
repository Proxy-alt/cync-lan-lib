"""Fixes ported from baudneo/cync-lan: #41, #42, #43, #48, #51, #63 and #65."""

from __future__ import annotations

import asyncio
import datetime
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from simulator import VirtualCyncDevice, build_23_auth, build_packet
from test_e2e_session import _serve, _shutdown, certs, reset_singletons  # noqa: F401

from cync_lan import devices as devices_mod
from cync_lan.const import LOCAL_TZ
from cync_lan.devices import CyncDevice, CyncTCPSession, _pick_command_sessions
from cync_lan.metadata.model_info import DeviceClassification, device_type_map
from cync_lan.packet import PacketBuilder
from cync_lan.server import nCyncServer
from cync_lan.structs import EntityState, GlobalObject

g = GlobalObject()


# --- the clock in the 0xC3 ack -------------------------------------------------


def _tz(minutes: int) -> datetime.timezone:
    return datetime.timezone(datetime.timedelta(minutes=minutes))


def test_c3_ack_reproduces_the_captured_packets():
    first = datetime.datetime(2024, 3, 10, 12, 4, 31, tzinfo=_tz(-300))
    assert PacketBuilder.build_c3_ack(first) == bytes(
        PacketBuilder.DEVICE_RESPONSE_CONNECTION_ACK
    )
    second = datetime.datetime(2024, 3, 11, 1, 14, 22, tzinfo=_tz(-300))
    assert PacketBuilder.build_c3_ack(second)[6:].hex(" ") == (
        "07 e8 03 0b 02 01 0e 16 fe 0c"
    )


@pytest.mark.parametrize(
    ("minutes", "encoded"), [(-360, -600), (330, 530), (-210, -330), (0, 0)]
)
def test_c3_ack_offset_is_hhmm(minutes, encoded):
    ack = PacketBuilder.build_c3_ack(
        datetime.datetime(2026, 12, 19, 8, 0, tzinfo=_tz(minutes))
    )
    assert struct.unpack(">h", ack[14:16]) == (encoded,)
    assert ack[10] == 7  # a Saturday


def test_c3_ack_defaults_to_now():
    ack = PacketBuilder.build_c3_ack()
    sent = datetime.datetime(struct.unpack(">H", ack[6:8])[0], *ack[8:10], *ack[11:14])
    now = datetime.datetime.now(LOCAL_TZ).replace(tzinfo=None)
    assert abs((now - sent).total_seconds()) < 5
    assert len(ack) == 16


# --- type 127 ------------------------------------------------------------------


def test_eave_lights_are_a_full_color_light():
    info = device_type_map[127]
    assert info.type == DeviceClassification.LIGHT
    assert info.supported
    assert info.capabilities.color and info.capabilities.tunable_white
    assert info.capabilities.dynamic


# --- activation ----------------------------------------------------------------

MAC = bytes.fromhex("78e36d010203")
ACTIVATION = build_packet(
    0x03,
    b"\x03\x00\x06" + MAC + bytes.fromhex("01289201001c0020") + b"0" * 32 + b"\x00",
)


def test_activation_ack_layout():
    ack = PacketBuilder.build_03_ack(b"\x01\x02\x03\x04", b"0123456789ABCDEF")
    assert ack == bytes.fromhex("080000001700010203040010") + (b"0123456789ABCDEF")
    for bad in (b"short", b"0123456789ABCDE\x00", b"0123456789ABCDE\xff"):
        with pytest.raises(ValueError):
            PacketBuilder.build_03_ack(b"\x01\x02\x03\x04", bad)


async def test_factory_reset_device_can_activate_and_log_in(
    real_sockets,
    certs,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setenv("CYNC_CLOUD_PASSTHROUGH", "0")
    server, port, task = await _serve(certs)
    try:
        async with VirtualCyncDevice("127.0.0.1", port) as device:
            await device.send_split(ACTIVATION, 3)
            ack = await device.read_packet()
            assert ack[0] == 0x08
            device_id = ack[6:10]
            assert 0 < int.from_bytes(device_id, "big") < 2**31

            await device.send(build_23_auth(device_id))
            assert (await device.read_packet())[0] == 0x28
            assert server.tcp_connections["127.0.0.1"].queue_id == device_id
    finally:
        await _shutdown(server, task)


@pytest.fixture
def env(monkeypatch):
    """A real server with fake bridges, and three devices that are online."""
    nCyncServer._instance = None
    nodes = {i: CyncDevice(i, 146, name=f"bulb {i}", entities={}) for i in (1, 2, 3)}
    server = nCyncServer(nodes)
    for node in nodes.values():
        node._online = True
    monkeypatch.setattr(g, "ncync_server", server)
    monkeypatch.setattr(g, "mqtt_client", MagicMock(pub_online=AsyncMock()))
    g.mqtt_client.parse_entity_state = AsyncMock(return_value=True)
    return server, nodes


def _session(ip: str = "10.0.0.1") -> CyncTCPSession:
    session = CyncTCPSession(MagicMock(), MagicMock(), ip)
    session.allowed_to_connect = True
    session.write = AsyncMock(return_value=True)
    return session


@pytest.mark.parametrize("passthrough", [False, True])
async def test_activation_is_left_to_the_cloud_when_relaying(env, passthrough):
    session = _session()
    session.mitm_mode, session.passthrough = True, passthrough
    session.cloud_writer = MagicMock(drain=AsyncMock())
    await session.parse_raw_data(ACTIVATION)
    session.cloud_writer.write.assert_called_once_with(ACTIVATION)
    session.write.assert_not_awaited()


async def test_a_stray_03_after_login_does_not_swallow_the_next_packet(env):
    """0x03 is a common payload byte. Read as a header here it would claim a
    length of 0xD300 bytes and hold back everything behind it."""
    session = _session()
    session.queue_id = b"\x01\x02\x03\x04"
    await session.parse_raw_data(b"\x03\x00\x00" + build_packet(0xD3))
    session.write.assert_awaited_once_with(PacketBuilder.build_d3_ack())
    assert not session.needs_more_data


async def test_resync_skips_03_before_login_too(env):
    session = _session()
    await session.parse_raw_data(b"\x84\x03\x00" + build_packet(0xD3))
    session.write.assert_awaited_once_with(PacketBuilder.build_d3_ack())


# --- offline votes -------------------------------------------------------------


def _pool(server, count):
    bridges = [
        SimpleNamespace(ip_address=f"10.0.0.{i}", is_app=False, closed=False)
        for i in range(1, count + 1)
    ]
    for b in bridges:
        b.is_closed = lambda b=b: b.closed
    server.tcp_connections = {b.ip_address: b for b in bridges}
    return bridges


async def _report(node, bridge, recently_seen=0):
    state = EntityState(name="bulb", dev_id=node.id, recently_seen=recently_seen)
    return await node.handle_entity_update(state, from_pkt="0x83", bridge=bridge)


async def test_one_bridge_repeating_itself_cannot_mark_a_device_offline(env):
    server, nodes = env
    bridges = _pool(server, 4)
    for _ in range(10):
        await _report(nodes[1], bridges[0])
    assert nodes[1].online
    assert nodes[1].num_late_states == 1


@pytest.mark.parametrize(("size", "needed"), [(1, 1), (2, 2), (3, 2), (8, 5), (9, 5)])
async def test_a_strict_majority_marks_a_device_offline(env, size, needed):
    server, nodes = env
    bridges = _pool(server, size)
    for bridge in bridges[: needed - 1]:
        await _report(nodes[1], bridge)
    assert nodes[1].online
    await _report(nodes[1], bridges[needed - 1])
    assert not nodes[1].online


async def test_a_valid_report_clears_the_votes(env):
    server, nodes = env
    bridges = _pool(server, 3)
    await _report(nodes[1], bridges[0])
    await _report(nodes[1], bridges[1], recently_seen=1)
    await _report(nodes[1], bridges[2])
    assert nodes[1].online


async def test_votes_from_bridges_that_left_do_not_count(env):
    server, nodes = env
    bridges = _pool(server, 5)
    await _report(nodes[1], bridges[0])
    await _report(nodes[1], bridges[1])
    bridges[0].closed = bridges[1].closed = True
    await _report(nodes[1], bridges[2])  # 1 of the 3 still here
    assert nodes[1].online


async def test_closing_a_dead_bridge_counts_the_votes_again(env):
    server, nodes = env
    bridges = _pool(server, 3)
    dead = _session("10.0.0.9")
    server.tcp_connections[dead.ip_address] = dead
    await _report(nodes[1], bridges[0])
    await _report(nodes[1], bridges[1])  # 2 of 4 is not a majority
    await _report(nodes[2], bridges[0])
    assert nodes[1].online

    await dead.close()

    assert not nodes[1].online  # 2 of 3 is
    assert nodes[2].online and nodes[3].online


async def test_shutting_down_marks_nothing_offline(env):
    server, nodes = env
    bridges = _pool(server, 1)
    nodes[1].stale_voters.add(bridges[0].ip_address)
    server.shutting_down = True
    assert server.revote_offline() == 0
    assert nodes[1].online


# --- mesh info refresh ---------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, 90), ("", 90), ("null", 90), ("0", 0), ("30", 30)],
)
def test_refresh_setting(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("CYNC_MESH_REFRESH_SECS", raising=False)
    else:
        monkeypatch.setenv("CYNC_MESH_REFRESH_SECS", value)
    g.reload_env()
    assert g.env.mesh_refresh_secs == expected


async def test_send_a3_keeps_asking_until_the_session_closes(env, monkeypatch):
    monkeypatch.setattr(g.env, "mesh_refresh_secs", 0.01)
    monkeypatch.setattr(devices_mod.random, "getrandbits", lambda _n: 1)
    session = _session()
    session.queue_id = b"\x01\x02\x03\x04"
    request = PacketBuilder.build_mesh_info_request(session.queue_id)

    def asked():
        return [c.args[0] for c in session.write.await_args_list].count(request)

    await session.send_a3()
    await asyncio.sleep(0.1)
    assert asked() >= 3
    first = session.tasks.mesh_refresh
    session.start_mesh_refresh()  # a second login replaces the timer
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert first.cancelled()

    # Long enough that only close() can end it, not its own is_closed() check.
    monkeypatch.setattr(g.env, "mesh_refresh_secs", 60)
    session.start_mesh_refresh()
    running = session.tasks.mesh_refresh
    await session.close()
    assert running.cancelled()


async def test_refresh_survives_a_timed_out_write(env, monkeypatch):
    monkeypatch.setattr(g.env, "mesh_refresh_secs", 0.01)
    session = _session()
    session.queue_id = b"\x01\x02\x03\x04"
    session.write.side_effect = TimeoutError
    session.start_mesh_refresh()
    await asyncio.sleep(0.1)
    assert session.write.await_count >= 2
    await session.tasks.cancel_all()


async def test_refresh_is_silent_in_capture_mode(env, monkeypatch):
    monkeypatch.setattr(g.env, "mesh_refresh_secs", 0.01)
    session = _session()
    session.queue_id = b"\x01\x02\x03\x04"
    session.start_mesh_refresh()
    session.mitm_mode = True
    await asyncio.sleep(0.05)
    session.write.assert_not_awaited()
    await session.tasks.cancel_all()


async def test_refresh_can_be_switched_off(env, monkeypatch):
    monkeypatch.setattr(g.env, "mesh_refresh_secs", 0)
    session = _session()
    session.start_mesh_refresh()
    assert session.tasks.mesh_refresh is None


async def test_an_unknown_device_is_not_reported_on_every_refresh(env):
    session = _session()
    session.queue_id = b"\x01\x02\x03\x04"
    entry = bytes([200, 0, 146]) + bytes(21)
    header = bytearray(14)
    header[8] = header[12] = 1
    for _ in range(10):
        await session._process_73_mesh_info(
            bytes(header) + entry, session.queue_id, "test:"
        )
    assert g.mqtt_client.report_unknown_device_id.call_count == 3


# --- command routing -----------------------------------------------------------


class _Bridge(SimpleNamespace):
    """SimpleNamespace compares by content, which would make any two bridges
    interchangeable in these tests."""

    __eq__ = object.__eq__
    __hash__ = object.__hash__


def _bridge(**kw):
    defaults = {"ready_to_control": True, "observe_only": False, "mitm_mode": False}
    return _Bridge(**{**defaults, **kw})


async def test_a_command_always_uses_the_targets_own_connection(env):
    _, nodes = env
    pool = [_bridge() for _ in range(8)]
    nodes[1].tcp_session = pool[5]
    for _ in range(50):
        picked = _pick_command_sessions(pool, 1, 0)
        assert picked[0] is pool[5]
        assert len(picked) == 2 and picked[1] is not pool[5]


async def test_a_group_address_is_not_mistaken_for_a_device(env, monkeypatch):
    _, nodes = env
    pool = [_bridge() for _ in range(4)]
    nodes[1].tcp_session = pool[0]
    monkeypatch.setattr(devices_mod.random, "sample", lambda p, k: p[-k:])
    assert _pick_command_sessions(pool, 1, 0x80) == pool[-2:]


@pytest.mark.parametrize(
    ("state", "used"),
    [
        ({"ready_to_control": False}, False),
        ({"mitm_mode": True, "observe_only": True}, False),
        # Passthrough: relays to the cloud, but still accepts our commands.
        ({"mitm_mode": True, "ready_to_control": False}, True),
    ],
)
async def test_own_connection_must_be_usable(env, monkeypatch, state, used):
    _, nodes = env
    pool = [_bridge(**state), _bridge(), _bridge()]
    nodes[1].tcp_session = pool[0]
    monkeypatch.setattr(devices_mod.random, "sample", lambda p, k: p[-k:] if k else [])
    assert (pool[0] in _pick_command_sessions(pool, 1, 0)) is used


async def test_a_closed_own_connection_is_ignored(env):
    _, nodes = env
    pool = [_bridge()]
    nodes[1].tcp_session = _bridge()
    assert _pick_command_sessions(pool, 1, 0) == pool
    assert _pick_command_sessions(pool, 99, 0) == pool
