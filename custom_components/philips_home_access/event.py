"""Activity events for Philips Home Access locks.

One event entity per lock. When the coordinator sees a new operation record
(door unlocked, locked, PIN used, alarm, ...) it fires an HA event that
automations can react to — e.g. notify when the door is unlocked.

The activity feed depends on the newer "/app/*" API, which needs the datacenter
host to be resolved (see docs/reverse-engineering-notes.md). Until then the
coordinator returns no activity and these entities simply stay idle.
"""
from __future__ import annotations

import logging

from homeassistant.components.event import EventEntity
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .api import (
    _RECORD_ID_KEYS,
    _RECORD_LIST_KEYS,
    _RECORD_TYPE_KEYS,
)
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

# Event types we expose. Exact record-type values from the cloud are not yet
# confirmed, so incoming types are mapped onto this set and anything unmatched
# becomes "other" (with the raw record kept in the event attributes).
EVENT_TYPES = [
    "lock",
    "unlock",
    "pin_unlock",
    "fingerprint_unlock",
    "manual_unlock",
    "app_unlock",
    "auto_lock",
    "alarm",
    "tamper",
    "doorbell",
    "operation",
]

# Numeric codes confirmed against the Philips app's Activities screen
# (DDL505 lock via DDL208 gateway):
#   eventCode 1 = locked, eventCode 2 = unlocked
#   eventSource 4 = fingerprint (pwdNickname names the fingerprint; the master
#   fingerprint reports userId 254, "Fingerprint 254"), eventSource 9 = inside
#   handle ("unlocked manually"). eventSource 255 appears on plain lock records.
EVENT_CODE_LOCK = 1
EVENT_CODE_UNLOCK = 2
EVENT_SOURCE_FINGERPRINT = 4
EVENT_SOURCE_MANUAL = 9
# The master fingerprint has no editable name; the cloud reports it as userId
# 254 with the placeholder "Fingerprint 254". The app shows "master fingerprint".
MASTER_FINGERPRINT_USER_ID = 254
MASTER_FINGERPRINT_NAME = "Master fingerprint"


def _first(record: dict, keys):
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def credential_name(record: dict) -> str | None:
    """Name of the credential (fingerprint or PIN) a record was made with.

    pwdNickname is the name set in the Philips app (e.g. "Rose"). userNickname
    is the app account that enrolled the credential, not the person using it,
    so it is only a last resort.
    """
    if (
        record.get("eventSource") == EVENT_SOURCE_FINGERPRINT
        and record.get("userId") == MASTER_FINGERPRINT_USER_ID
    ):
        return MASTER_FINGERPRINT_NAME
    return record.get("pwdNickname") or record.get("userNickname") or None


def records_from(activity) -> list[dict]:
    """Public alias used by the sensor platform."""
    return _records_from(activity)


def _records_from(activity) -> list[dict]:
    """Pull the record list out of whatever envelope the API returns."""
    if isinstance(activity, list):
        return [r for r in activity if isinstance(r, dict)]
    if isinstance(activity, dict):
        for key in _RECORD_LIST_KEYS:
            value = activity.get(key)
            if isinstance(value, list):
                return [r for r in value if isinstance(r, dict)]
        # A single record returned bare.
        if _first(activity, _RECORD_ID_KEYS) is not None:
            return [activity]
    return []


def _classify(record: dict) -> str:
    """Best-effort event type for an operation record.

    Records carry numeric eventType/eventCode/eventSource whose full meaning is
    not documented, so classification is heuristic and the raw codes are always
    exposed in the event attributes for automations to match on precisely. A
    non-empty pwdNickname means a PIN credential was used.
    """
    code = record.get("eventCode")
    source = record.get("eventSource")
    if code == EVENT_CODE_UNLOCK:
        if source == EVENT_SOURCE_FINGERPRINT:
            return "fingerprint_unlock"
        if source == EVENT_SOURCE_MANUAL:
            return "manual_unlock"
        if record.get("pwdNickname"):
            return "pin_unlock"
        return "unlock"
    if code == EVENT_CODE_LOCK:
        return "lock"

    raw = _first(record, _RECORD_TYPE_KEYS)
    text = str(raw).lower() if raw is not None else ""
    # String-typed records (if the API ever returns them) keep the old keywords.
    if any(t in text for t in ("tamper", "pry", "destroy")):
        return "tamper"
    if any(t in text for t in ("alarm", "duress", "warn")):
        return "alarm"
    if "doorbell" in text or "visit" in text:
        return "doorbell"
    if "auto" in text and "lock" in text:
        return "auto_lock"
    if "finger" in text:
        return "fingerprint_unlock"
    if "pin" in text or "password" in text or "passcode" in text:
        return "pin_unlock"
    if "app" in text or "remote" in text:
        return "app_unlock"
    if "unlock" in text or "open" in text:
        return "unlock"
    if "lock" in text or "close" in text:
        return "lock"
    # Numeric records: a PIN credential leaves a pwdNickname.
    if record.get("pwdNickname"):
        return "pin_unlock"
    return "operation"


async def async_setup_entry(hass, entry, async_add_entities):
    coordinator = hass.data[DOMAIN][entry.entry_id]
    lock_devices = [
        d for d in coordinator.data["devices"].values() if d.get("deviceType") == "LOCK"
    ]
    async_add_entities(PhilipsActivityEvent(coordinator, d) for d in lock_devices)


class PhilipsActivityEvent(CoordinatorEntity, EventEntity):
    _attr_event_types = EVENT_TYPES
    _attr_icon = "mdi:history"

    def __init__(self, coordinator, device):
        super().__init__(coordinator)
        self._esn = device["wifiSN"]
        self._attr_name = f"{device.get('lockNickname', 'Lock')} Activity"
        self._attr_unique_id = f"philips_{self._esn}_activity"
        self._attr_device_info = {"identifiers": {(DOMAIN, self._esn)}}
        self._last_record_id = None

    def _handle_coordinator_update(self) -> None:
        activity = (self.coordinator.data or {}).get("activity", {}).get(self._esn)
        records = _records_from(activity)
        if not records:
            return

        newest_id = _first(records[0], _RECORD_ID_KEYS)

        # On the first poll, remember where we are without firing a burst of
        # historical events.
        if self._last_record_id is None:
            self._last_record_id = newest_id
            return

        if newest_id == self._last_record_id:
            return

        # Records arrive newest first. Fire every record newer than the last one
        # seen, oldest first, so a short unlock-then-auto-lock sequence between
        # two polls still produces the unlock event (and who did it).
        new_records = []
        for record in records:
            if _first(record, _RECORD_ID_KEYS) == self._last_record_id:
                break
            new_records.append(record)
        self._last_record_id = newest_id

        for record in reversed(new_records):
            event_type = _classify(record)
            attributes = {
                "user": credential_name(record),
                "user_id": record.get("userId"),
                "record_id": _first(record, _RECORD_ID_KEYS),
                "time": record.get("timesTamp") or record.get("createTime"),
                # Raw codes so automations can match precisely on the real values.
                "event_code": record.get("eventCode"),
                "event_type_code": record.get("eventType"),
                "event_source": record.get("eventSource"),
                "pin_nickname": credential_name(record),
                "raw": record,
            }
            _LOGGER.debug("event: firing %s for esn=%s", event_type, self._esn)
            self._trigger_event(event_type, attributes)
            self.async_write_ha_state()
