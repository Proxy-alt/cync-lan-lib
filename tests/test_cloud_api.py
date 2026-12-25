"""Tests for src/cync_lan/cloud_api.py's motion-sensor schedule decoding.

First direct unit tests for this file - it has no HA dependency (these are
plain sync/async functions against `cync_lan.cloud_api`, not the
`custom_components.cync_lan` package), living alongside the rest of the
suite so the same `pytest tests/components/cync_lan/` invocation picks
them up. See docs/cync_automations.md for the full research this decode
logic is based on.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from cync_lan import cloud_api
from cync_lan.cloud_api import (
    CyncCloudAPI,
    _decode_sensor_schedule_slot,
    _decode_sensor_schedules,
)
from cync_lan.config import CyncConfig

# Real (slightly malformed - see docs/cync_automations.md's data-quality
# caveat) example from a live account: duplicate id=1, no id=0.
REAL_RAW_SCHEDULES = [
    {
        "brightness": 100,
        "cct": 1,
        "displayName": "",
        "endTime": "2021-05-30 08:59",
        "id": 1,
        "isEnabled": True,
        "simpleMode": True,
        "startTime": "2021-05-30 06:00",
    },
    {
        "brightness": 100,
        "cct": 1,
        "displayName": "",
        "endTime": "2021-05-30 18:59",
        "id": 1,
        "isEnabled": True,
        "simpleMode": True,
        "startTime": "2021-05-30 09:00",
    },
    {
        "brightness": 100,
        "cct": 1,
        "displayName": "",
        "endTime": "2021-05-30 20:59",
        "id": 2,
        "isEnabled": True,
        "simpleMode": True,
        "startTime": "2021-05-30 19:00",
    },
    {
        "brightness": 100,
        "cct": 1,
        "displayName": "",
        "endTime": "2021-05-30 05:59",
        "id": 3,
        "isEnabled": True,
        "simpleMode": True,
        "startTime": "2021-05-30 21:00",
    },
]


def test_decode_slot_happy_path():
    slot = _decode_sensor_schedule_slot(
        {
            "brightness": 80,
            "cct": 50,
            "displayName": "",
            "endTime": "2021-05-30 08:59",
            "id": 0,
            "isEnabled": True,
            "simpleMode": True,
            "startTime": "2021-05-30 06:00",
        }
    )
    assert slot == {
        "slot_id": 0,
        "enabled": True,
        "mode": "simple",
        "start_time": "06:00",
        "end_time": "08:59",
        "brightness": 80,
        "cct": 50,
        "display_name": "",
    }


def test_decode_slot_disabled_and_occupancy_modes():
    base = {"id": 1, "startTime": "2021-05-30 06:00", "endTime": "2021-05-30 08:59"}

    disabled = _decode_sensor_schedule_slot(
        {**base, "isEnabled": False, "simpleMode": True}
    )
    assert disabled["mode"] == "disabled"
    assert disabled["enabled"] is False

    occupancy = _decode_sensor_schedule_slot(
        {**base, "isEnabled": True, "simpleMode": False}
    )
    assert occupancy["mode"] == "occupancy"

    simple = _decode_sensor_schedule_slot(
        {**base, "isEnabled": True, "simpleMode": True}
    )
    assert simple["mode"] == "simple"


def test_decode_slot_rejects_out_of_range_id():
    base = {
        "startTime": "2021-05-30 06:00",
        "endTime": "2021-05-30 08:59",
        "isEnabled": True,
    }
    assert _decode_sensor_schedule_slot({**base, "id": 4}) is None
    assert _decode_sensor_schedule_slot({**base, "id": -1}) is None
    assert _decode_sensor_schedule_slot({**base, "id": None}) is None


def test_decode_slot_rejects_missing_times():
    base = {"id": 0, "isEnabled": True}
    assert _decode_sensor_schedule_slot({**base, "endTime": "2021-05-30 08:59"}) is None
    assert (
        _decode_sensor_schedule_slot({**base, "startTime": "2021-05-30 06:00"}) is None
    )
    assert _decode_sensor_schedule_slot(base) is None


def test_decode_schedules_duplicate_id_last_write_wins():
    decoded = _decode_sensor_schedules(REAL_RAW_SCHEDULES)
    assert set(decoded.keys()) == {"daytime", "evening", "sleep"}
    # The *second* id:1 entry (09:00-18:59) wins over the first (06:00-08:59).
    assert decoded["daytime"]["start_time"] == "09:00"
    assert decoded["daytime"]["end_time"] == "18:59"


def test_decode_schedules_empty_or_none_input():
    assert _decode_sensor_schedules([]) == {}
    assert _decode_sensor_schedules(None) == {}


def test_decode_schedules_skips_non_dict_entries():
    assert _decode_sensor_schedules(["garbage", None, 5]) == {}


def _minimal_home(group_extra: dict | None = None) -> dict:
    return {
        "name": "Our Home",
        "properties": {
            "bulbsArray": [
                {
                    "deviceID": "123456789005",
                    "displayName": "Utility Room Light",
                    "mac": "AA:BB:CC:DD:EE:FF",
                    "deviceType": 137,
                    "firmwareVersion": "1.0.0",
                }
            ],
            "groupsArray": [
                {
                    "groupID": 32770,
                    "displayName": "Utility Room",
                    "deviceIDArray": [5],
                    "isSubgroup": False,
                    **(group_extra or {}),
                }
            ],
        },
    }


async def test_parse_raw_export_includes_sensor_schedules():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _minimal_home({"sensorSchedules": REAL_RAW_SCHEDULES})

    result = await api._parse_raw_export([home])

    group = result["exported_homes"]["Our Home"]["groups"][32770]
    assert set(group["sensor_schedules"].keys()) == {"daytime", "evening", "sleep"}
    assert group["name"] == "Utility Room"
    assert group["device_ids"] == [5]


async def test_parse_raw_export_group_without_schedules_gets_empty_dict():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _minimal_home()  # no sensorSchedules key at all

    result = await api._parse_raw_export([home])

    group = result["exported_homes"]["Our Home"]["groups"][32770]
    assert group["sensor_schedules"] == {}


def _home_with_scenes_and_schedules(scenes=None, schedules=None) -> dict:
    home = _minimal_home()
    home["properties"]["sceneArray"] = scenes or []
    home["properties"]["schedules"] = schedules or []
    return home


async def test_parse_raw_export_scenes():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(
        scenes=[{"sceneID": 3, "displayName": "Movie Night", "isReal": True}]
    )

    result = await api._parse_raw_export([home])

    scenes = result["exported_homes"]["Our Home"]["scenes"]
    assert scenes == {3: {"name": "Movie Night"}}


async def test_parse_raw_export_scene_without_display_name_gets_fallback():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(scenes=[{"sceneID": 3, "displayName": ""}])

    result = await api._parse_raw_export([home])

    assert result["exported_homes"]["Our Home"]["scenes"][3]["name"] == "Scene 3"


async def test_parse_raw_export_scene_without_id_is_skipped():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(scenes=[{"displayName": "No ID"}])

    result = await api._parse_raw_export([home])

    assert result["exported_homes"]["Our Home"]["scenes"] == {}


async def test_parse_raw_export_no_scenes_key_gets_empty_dict():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _minimal_home()  # no sceneArray key at all

    result = await api._parse_raw_export([home])

    assert result["exported_homes"]["Our Home"]["scenes"] == {}


async def test_parse_raw_export_schedules():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(
        schedules=[
            {
                "scheduleID": 7,
                "displayName": "Weekday Morning",
                "state": True,
                "trigger": {"action": {"sceneID": 3}, "startTime": "07:00"},
            }
        ]
    )

    result = await api._parse_raw_export([home])

    schedules = result["exported_homes"]["Our Home"]["schedules"]
    assert schedules == {7: {"name": "Weekday Morning", "scene_id": 3, "enabled": True}}


async def test_parse_raw_export_schedule_falls_back_to_id_field():
    """scheduleID and id both exist on the real DTO with no confirmed
    distinction - scheduleID is preferred but id must work as a fallback."""
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(
        schedules=[
            {
                "id": 9,
                "displayName": "Fallback",
                "trigger": {"action": {"sceneID": 4}},
            }
        ]
    )

    result = await api._parse_raw_export([home])

    schedules = result["exported_homes"]["Our Home"]["schedules"]
    assert 9 in schedules
    assert schedules[9]["scene_id"] == 4
    # state absent -> defaults to enabled
    assert schedules[9]["enabled"] is True


async def test_parse_raw_export_schedule_without_scene_id_is_skipped():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _home_with_scenes_and_schedules(
        schedules=[{"scheduleID": 7, "displayName": "Broken", "trigger": {}}]
    )

    result = await api._parse_raw_export([home])

    assert result["exported_homes"]["Our Home"]["schedules"] == {}


async def test_parse_raw_export_no_schedules_key_gets_empty_dict():
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    home = _minimal_home()  # no schedules key at all

    result = await api._parse_raw_export([home])

    assert result["exported_homes"]["Our Home"]["schedules"] == {}


# ---------------------------------------------------------------------------
# Token refresh
#
# Regression tests for a bug found on a live install, where every scheduled
# export refresh failed with:
#
#   ValidationError: 2 validation errors for ComputedTokenStruct
#   user_id    Field required
#   authorize  Field required
#
# The refresh endpoint answers with a new access/refresh token pair only -
# user_id and authorize do not change, so it does not resend them.
# ---------------------------------------------------------------------------


class _FakeTokenResponse:
    ok = True

    def __init__(self, payload):
        self._payload = payload

    async def json(self):
        return self._payload


class _FakeTokenSession:
    """Answers one token POST with a fixed payload."""

    def __init__(self, payload):
        self._payload = payload
        self.posted = []

    async def post(self, url, **kwargs):
        self.posted.append((url, kwargs))
        return _FakeTokenResponse(self._payload)


def _api_with_cached_token(payload):
    from cync_lan.structs import ComputedTokenStruct

    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    api.http_session = _FakeTokenSession(payload)
    api._session_injected = True
    api.token_cache = ComputedTokenStruct(
        access_token="old-access",
        refresh_token="old-refresh",
        user_id=12345,
        authorize="authorize-blob",
        expire_in=7200,
        issued_at=datetime.datetime.now(datetime.UTC),
    )
    return api


async def test_refresh_carries_over_identity_fields(monkeypatch):
    """The real refresh response shape: new tokens, no identity fields.

    Before the fix this raised ValidationError straight out of a method
    declared to return bool.
    """
    api = _api_with_cached_token(
        {
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expire_in": 7200,
        }
    )
    written = {}

    async def _capture(tkn):
        written["token"] = tkn
        return True

    monkeypatch.setattr(api, "write_token_cache", _capture)

    assert await api.refresh_access_token() is True
    assert written["token"].access_token == "new-access"
    # Carried over from the token being refreshed, not from the response.
    assert written["token"].user_id == 12345
    assert written["token"].authorize == "authorize-blob"


async def test_refresh_response_the_model_rejects_returns_false(monkeypatch):
    """A genuinely unusable response must be reported as a failed refresh,
    not raised. `_send_tkn_post` is declared `-> bool` and its callers -
    check_token, and every config flow above it - treat an exception as an
    unexpected error rather than an auth failure."""
    CyncCloudAPI._instance = None
    api = CyncCloudAPI()
    api.http_session = _FakeTokenSession({"nothing": "usable"})
    api._session_injected = True
    api.token_cache = None

    assert await api._send_tkn_post("https://example.invalid/token", {}) is False


async def test_full_login_response_is_unaffected(monkeypatch):
    """A login returns every field itself; the carry-over must not override
    what the server actually sent."""
    api = _api_with_cached_token(
        {
            "access_token": "login-access",
            "refresh_token": "login-refresh",
            "user_id": 99999,
            "authorize": "fresh-authorize",
            "expire_in": 7200,
        }
    )
    written = {}

    async def _capture(tkn):
        written["token"] = tkn
        return True

    monkeypatch.setattr(api, "write_token_cache", _capture)

    assert await api._send_tkn_post("https://example.invalid/token", {}) is True
    assert written["token"].user_id == 99999
    assert written["token"].authorize == "fresh-authorize"


# --------------------------------------------------------------------------
# Firmware capture. Downloads for inspection; must never install.
# --------------------------------------------------------------------------


def _fw_task(**over):
    task = {
        "target_version_url": "https://example.invalid/fw.bin",
        "target_version": "1234",
        "from_version": "1000",
        "product_id": "abc123",
        "target_version_md5": hashlib.md5(b"FIRMWARE").hexdigest(),
        "target_version_size": len(b"FIRMWARE"),
    }
    task.update(over)
    return task


class _FakeGet:
    def __init__(self, payload: bytes, status: int = 200):
        self._payload, self.status = payload, status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def read(self):
        return self._payload


async def test_capture_firmware_writes_the_image_and_a_sidecar(tmp_path):
    api = CyncCloudAPI()
    api.http_session = MagicMock()
    api.http_session.get = lambda *a, **k: _FakeGet(b"FIRMWARE")

    path = await api.capture_firmware(_fw_task(), dest_dir=str(tmp_path))

    assert path is not None and path.suffix == ".bin"
    assert path.read_bytes() == b"FIRMWARE"
    meta = json.loads((tmp_path / f"{path.stem}.json").read_text())
    assert meta["md5_matches"] is True
    assert meta["size_matches"] is True
    assert meta["bytes_written"] == 8


async def test_capture_firmware_keeps_an_image_that_fails_verification(tmp_path):
    """A truncated or re-signed image is itself the finding. Deleting it would
    destroy the evidence that something is off."""
    api = CyncCloudAPI()
    api.http_session = MagicMock()
    api.http_session.get = lambda *a, **k: _FakeGet(b"TRUNCATED")

    path = await api.capture_firmware(_fw_task(), dest_dir=str(tmp_path))

    assert path is not None and path.exists()
    meta = json.loads((tmp_path / f"{path.stem}.json").read_text())
    assert meta["md5_matches"] is False


async def test_capture_firmware_does_not_refetch_what_it_already_has(tmp_path):
    api = CyncCloudAPI()
    calls = []

    def _get(*a, **k):
        calls.append(a)
        return _FakeGet(b"FIRMWARE")

    api.http_session = MagicMock()
    api.http_session.get = _get

    await api.capture_firmware(_fw_task(), dest_dir=str(tmp_path))
    await api.capture_firmware(_fw_task(), dest_dir=str(tmp_path))
    assert len(calls) == 1


async def test_capture_firmware_has_no_way_to_reach_a_device():
    """Structural, not behavioural. The value of this feature depends on it
    being incapable of flashing, so assert on the signature and body rather
    than trusting that today's implementation happens not to."""
    import inspect

    src = inspect.getsource(CyncCloudAPI.capture_firmware)
    sig = inspect.signature(CyncCloudAPI.capture_firmware)

    assert set(sig.parameters) == {"self", "task", "dest_dir"}, (
        "capture must not take a device, session or opcode argument"
    )
    for forbidden in ("send(", "write(", "0x4F", "StartHubFirmware", "ota_start"):
        assert forbidden not in src, f"capture path references {forbidden!r}"


# ---------------------------------------------------------------------------
# OTP codes are strings, not integers
# ---------------------------------------------------------------------------


@pytest.fixture
def _credentials():
    """Credentials as an argument rather than a patched module global.

    These were `monkeypatch.setattr(cloud_api, "CYNC_ACCOUNT_USERNAME", ...)`
    for as long as cloud_api bound them at import. Passing a config is not
    merely tidier - patching the module could only ever describe one account
    per process, which is the same limitation that made a second Home
    Assistant integration silently authenticate as the first one's user.
    """
    return CyncConfig(
        config_dir="/nonexistent/cync-test",
        username="user@example.com",
        password="correct horse battery",
    )


async def _sent_otp(code, monkeypatch, config):
    """Run send_otp and return what it put in the request body.

    The stubs still go through monkeypatch, but no longer because they would
    otherwise leak: instances are ordinary objects now, so a plain assignment
    would die with this one. It used to be that `api._send_tkn_post = ...`
    outlived the test and every later one inherited the stub, since every
    CyncCloudAPI() was the same object - caught exactly that way, when these
    passed alone and broke test_error_paths.py in the full suite.
    """
    captured = {}

    async def _post(url, data, lp=None):
        captured.update(data)
        return True

    api = cloud_api.CyncCloudAPI(config)
    monkeypatch.setattr(api, "_check_session", AsyncMock(return_value=None))
    monkeypatch.setattr(api, "_send_tkn_post", _post)
    ok = await api.send_otp(code)
    return ok, captured


async def test_a_leading_zero_otp_survives_to_the_wire(_credentials, monkeypatch):
    """Reported by @baudneo on PR #1. int("012345") is 12345 - six digits
    become five, and the vendor rejects it with nothing to explain why."""
    ok, sent = await _sent_otp("012345", monkeypatch, _credentials)
    assert ok is True
    assert sent["two_factor"] == "012345"


async def test_an_all_zero_otp_is_not_mistaken_for_a_missing_one(
    _credentials, monkeypatch
):
    """The nastier form of the same bug: "000000" coerced to 0, hit the
    falsy check, and was reported as "OTP code must be provided" for a code
    the user had typed correctly."""
    ok, sent = await _sent_otp("000000", monkeypatch, _credentials)
    assert ok is True
    assert sent["two_factor"] == "000000"


async def test_integer_codes_are_still_accepted_and_padded(_credentials, monkeypatch):
    """Callers have been passing ints. One that never had a leading zero is
    unharmed; one that already lost it cannot be recovered here."""
    ok, sent = await _sent_otp(123456, monkeypatch, _credentials)
    assert ok is True
    assert sent["two_factor"] == "123456"


async def test_the_password_is_truncated_to_sixteen_characters(
    _credentials, monkeypatch
):
    """PR #1: the vendor started rejecting longer passwords with a 400."""
    _, sent = await _sent_otp("123456", monkeypatch, _credentials)
    assert sent["password"] == "correct horse ba"
    assert len(sent["password"]) == 16


async def test_a_non_numeric_code_is_refused(_credentials, monkeypatch):
    api = cloud_api.CyncCloudAPI(_credentials)
    monkeypatch.setattr(api, "_check_session", AsyncMock(return_value=None))
    assert await api.send_otp("12ab56") is False
    assert await api.send_otp("   ") is False


async def test_missing_credentials_are_reported_not_raised(monkeypatch):
    """The truncation subscripts the password, and it defaults to None, so an
    unconfigured account raised TypeError instead of saying what was wrong.
    request_otp has always guarded this; send_otp only started needing to."""
    api = cloud_api.CyncCloudAPI(CyncConfig(config_dir="/nonexistent/cync-test"))
    monkeypatch.setattr(api, "_check_session", AsyncMock(return_value=None))
    assert await api.send_otp("123456") is False


async def test_a_password_is_truncated_but_never_trimmed(_credentials, monkeypatch):
    """Truncating to 16 must not quietly become stripping. A space is a legal
    password character, and an account whose stored password really ends in
    one is indistinguishable from a stray keystroke - only one of those two
    guesses can be right, and silently picking the other one locks the user
    out with a "password error" they cannot act on."""
    padded = "hunter2" + " " * 9  # exactly 16, the last nine of them spaces
    _, sent = await _sent_otp(
        "123456", monkeypatch, _credentials.with_credentials("u@e.com", padded)
    )
    assert sent["password"] == padded

    _, sent = await _sent_otp(
        "123456",
        monkeypatch,
        _credentials.with_credentials("u@e.com", "MyPasswordIsCool "),
    )
    assert sent["password"] == "MyPasswordIsCool", "only the 17th character goes"


# --------------------------------------------------------------------------
# A failed export must never replace a good config. Consumers delete every
# device missing from the file, so writing an empty one wiped whole installs
# when the token expired mid-refresh. Proxy-alt/cync-lan#67.
# --------------------------------------------------------------------------

_EXPIRED = {"error": {"msg": "Access-Token Expired", "code": 4031021}}
_NEW_TOKENS = {
    "access_token": "new-access",
    "refresh_token": "new-refresh",
    "expire_in": 604800,
}


class _Reply:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status
        self.ok = status < 400

    async def json(self):
        return self.payload

    async def text(self):
        return json.dumps(self.payload)


class _FakeCloud:
    """Replays queued replies; an exception in the queue is raised."""

    def __init__(self, gets=(), posts=()):
        self.gets, self.posts = list(gets), list(posts)
        self.tokens_used = []

    @staticmethod
    def _next(queue):
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    async def get(self, url, headers=None, **kwargs):
        self.tokens_used.append(headers["Access-Token"])
        return self._next(self.gets)

    async def post(self, url, **kwargs):
        return self._next(self.posts)


async def _export_api(tmp_path, cloud, expires_in=86400):
    """A client with a real on-disk token cache and an existing good config."""
    from cync_lan.structs import ComputedTokenStruct

    api = CyncCloudAPI(
        config=CyncConfig(config_dir=str(tmp_path), secret_key="k"), session=cloud
    )
    await api.write_token_cache(
        ComputedTokenStruct(
            access_token="old-access",
            refresh_token="old-refresh",
            user_id=1,
            authorize="a",
            expire_in=604800,
            issued_at=datetime.datetime.now(datetime.UTC)
            - datetime.timedelta(seconds=604800 - expires_in),
        )
    )
    cfg = Path(api.config.config_file_path)
    cfg.write_text(GOOD_CONFIG)
    return api, cfg


GOOD_CONFIG = "exported_homes:\n  Our Home:\n    devices:\n      5: {name: Lamp}\n"


async def test_expired_token_is_refreshed_and_the_export_retried(tmp_path):
    cloud = _FakeCloud(
        gets=[_Reply(_EXPIRED, 403), _Reply([_minimal_home()])],
        posts=[_Reply(_NEW_TOKENS)],
    )
    api, cfg = await _export_api(tmp_path, cloud)

    assert await api.export_config_file() is True
    assert cloud.tokens_used == ["old-access", "new-access"]
    assert "Utility Room Light" in cfg.read_text()
    assert api.needs_reauth is False


@pytest.mark.parametrize(
    ("posts", "needs_reauth"),
    [
        ([_Reply({"error": {"msg": "bad token", "code": 1}}, 400)], True),
        ([_Reply({}, 503)], False),
        ([_Reply({}, 429)], False),
        ([TimeoutError()], False),
    ],
    ids=["rejected", "outage", "rate-limited", "timeout"],
)
async def test_failed_refresh_keeps_the_existing_config(tmp_path, posts, needs_reauth):
    cloud = _FakeCloud(gets=[_Reply(_EXPIRED, 403)], posts=posts)
    api, cfg = await _export_api(tmp_path, cloud)

    assert await api.export_config_file() is False
    assert cfg.read_text() == GOOD_CONFIG
    assert api.needs_reauth is needs_reauth


async def test_expiry_is_retried_only_once(tmp_path):
    cloud = _FakeCloud(
        gets=[_Reply(_EXPIRED, 403), _Reply(_EXPIRED, 403)],
        posts=[_Reply(_NEW_TOKENS)],
    )
    api, cfg = await _export_api(tmp_path, cloud)

    assert await api.export_config_file() is False
    assert cfg.read_text() == GOOD_CONFIG
    assert api.needs_reauth is True


@pytest.mark.parametrize(
    "reply",
    [
        {"error": {"msg": "server busy", "code": 5000000}},
        [],
        [{"name": "Our Home", "id": 1, "properties": {}}],
    ],
    ids=["other-error", "empty-list", "home-without-devices"],
)
async def test_an_export_without_devices_keeps_the_existing_config(tmp_path, reply):
    api, cfg = await _export_api(tmp_path, _FakeCloud(gets=[_Reply(reply)]))

    assert await api.export_config_file() is False
    assert cfg.read_text() == GOOD_CONFIG


@pytest.mark.parametrize("known", [True, False])
async def test_one_failing_home_blocks_the_export_only_if_it_had_devices(
    tmp_path, known
):
    """A home that has never exported must not block the others forever."""
    other = {**_minimal_home(), "name": "Cabin"}
    failing = {
        "name": "Our Home" if known else "Shared Home",
        "id": 2,
        "product_id": "p",
    }
    cloud = _FakeCloud(
        gets=[
            _Reply([other, failing]),
            _Reply({"error": {"msg": "server busy", "code": 5000000}}, 500),
        ]
    )
    api, cfg = await _export_api(tmp_path, cloud)

    assert await api.export_config_file() is not known
    assert ("Cabin" in cfg.read_text()) is not known


async def test_a_first_export_with_no_existing_config_is_written(tmp_path):
    api, cfg = await _export_api(tmp_path, _FakeCloud(gets=[_Reply([])]))
    cfg.unlink()

    assert await api.export_config_file() is True
    assert cfg.exists()


async def test_token_is_refreshed_before_it_expires(tmp_path):
    cloud = _FakeCloud(posts=[_Reply(_NEW_TOKENS)])
    api, _ = await _export_api(tmp_path, cloud, expires_in=30)

    assert await api.check_token() is True
    assert api.token_cache.access_token == "new-access"


async def test_failed_early_refresh_still_uses_the_valid_token(tmp_path):
    cloud = _FakeCloud(posts=[_Reply({}, 400)])
    api, _ = await _export_api(tmp_path, cloud, expires_in=30)

    assert await api.check_token() is True
    assert api.token_cache.access_token == "old-access"
    assert api.needs_reauth is False


async def test_missing_token_cache_needs_reauth(tmp_path):
    api = CyncCloudAPI(
        config=CyncConfig(config_dir=str(tmp_path), secret_key="k"),
        session=_FakeCloud(),
    )
    assert await api.check_token() is False
    assert api.needs_reauth is True


@pytest.mark.parametrize(
    "home_id",
    [123456789, 1234567895, "1234567895", None, ""],
    ids=[
        "nine-digit",
        "ten-digit",
        "string-id",
        "legacy-export",
        "empty-home-id",
    ],
)
async def test_parse_raw_export_variable_length_home_id(home_id, tmp_path):
    """Multi-outlet devices must support variable-length home IDs."""
    api = CyncCloudAPI(config=CyncConfig(config_dir=str(tmp_path)))

    def make_device(suffix, name, device_type, firmware="1.2.313"):
        return {
            "deviceID": int(f"{home_id or 123456789}{suffix}"),
            "displayName": name,
            "deviceType": device_type,
            "firmwareVersion": firmware,
            "mac": "02:00:00:00:00:01",
            "wifiMac": "02:00:00:00:00:02",
        }

    home = {
        "id": home_id,
        "name": "Test Home",
        "properties": {
            "bulbsArray": [
                make_device("001001", "Outlet A1", 67, ""),
                make_device("002001", "Outlet A2", 67, ""),
                make_device("001", "Outdoor Plug A", 67),
                make_device("001002", "Outlet B1", 67, ""),
                make_device("002002", "Outlet B2", 67, ""),
                make_device("002", "Outdoor Plug B", 67),
                make_device("043", "Indoor Plug", 68, "1.0.386"),
            ],
            "groupsArray": [],
        },
    }

    if home_id is None:
        del home["id"]

    result = await api._parse_raw_export([home])
    devices = result["exported_homes"]["Test Home"]["devices"]

    assert set(devices) == {1, 2, 43}

    assert devices[1]["endpoints"] == {
        1: "Outlet A1",
        2: "Outlet A2",
    }

    assert devices[2]["endpoints"] == {
        1: "Outlet B1",
        2: "Outlet B2",
    }

    assert devices[43]["endpoints"] == {
        0: "Indoor Plug",
    }


@pytest.mark.parametrize(
    "invalid_id",
    [
        "9876543215001",
        "123456789501",
        "1234567895abc",
    ],
    ids=["wrong-prefix", "short-suffix", "nonnumeric-suffix"],
)
async def test_parse_raw_export_invalid_device_id(invalid_id, tmp_path, caplog):
    """Malformed identifiers must not prevent valid devices from importing."""
    api = CyncCloudAPI(config=CyncConfig(config_dir=str(tmp_path)))

    valid_device = {
        "deviceID": 1234567895043,
        "displayName": "Indoor Plug",
        "deviceType": 68,
        "firmwareVersion": "1.0.386",
        "mac": "02:00:00:00:00:01",
        "wifiMac": "02:00:00:00:00:02",
    }

    invalid_device = {
        **valid_device,
        "deviceID": invalid_id,
        "displayName": "Invalid Device",
    }

    home = {
        "id": 1234567895,
        "name": "Test Home",
        "properties": {
            "bulbsArray": [invalid_device, valid_device],
            "groupsArray": [],
        },
    }

    result = await api._parse_raw_export([home])
    devices = result["exported_homes"]["Test Home"]["devices"]

    assert set(devices) == {43}
    assert devices[43]["endpoints"] == {0: "Indoor Plug"}

    assert any(
        "Device ID does not match its home ID" in message
        or "Invalid device ID suffix" in message
        for message in caplog.messages
    )


async def test_parse_raw_export_genuine_duplicate_endpoint(tmp_path, caplog):
    """Genuine duplicates must not overwrite valid outlet definitions."""
    api = CyncCloudAPI(config=CyncConfig(config_dir=str(tmp_path)))

    parent = {
        "deviceID": 1234567895001,
        "displayName": "Outdoor Plug",
        "deviceType": 67,
        "firmwareVersion": "1.2.313",
        "mac": "02:00:00:00:00:01",
        "wifiMac": "02:00:00:00:00:02",
    }

    outlet_one = {
        **parent,
        "deviceID": 1234567895001001,
        "displayName": "Outlet 1",
        "firmwareVersion": "",
    }

    outlet_two = {
        **outlet_one,
        "deviceID": 1234567895002001,
        "displayName": "Outlet 2",
    }

    duplicate = {
        **outlet_one,
        "displayName": "Duplicate Outlet",
    }

    home = {
        "id": 1234567895,
        "name": "Test Home",
        "properties": {
            "bulbsArray": [
                outlet_one,
                duplicate,
                outlet_two,
                parent,
            ],
            "groupsArray": [],
        },
    }

    result = await api._parse_raw_export([home])
    devices = result["exported_homes"]["Test Home"]["devices"]

    assert devices[1]["endpoints"] == {
        1: "Outlet 1",
        2: "Outlet 2",
    }

    assert "Duplicate sub-device ID 1" in caplog.text
