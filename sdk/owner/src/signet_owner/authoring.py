"""Companion conversions. Never interpret a policy or decide authorization here."""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import re
import json


def read_json(source: str | bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON property {key!r}")
            result[key] = value
        return result

    return json.loads(source, object_pairs_hook=unique)


def cutoff(local: str, zone: str) -> dict:
    try:
        value = datetime.fromisoformat(local)
        if value.tzinfo is not None:
            raise ValueError
        tz = ZoneInfo(zone)
        instants = {value.replace(tzinfo=tz, fold=fold).astimezone(timezone.utc) for fold in (0, 1)}
        if len(instants) != 1 or next(iter(instants)).astimezone(tz).replace(tzinfo=None) != value:
            raise ValueError
        instant = instants.pop()
        return {"expires_at": int(instant.timestamp()), "utc": instant.isoformat(),
                "local": instant.astimezone(tz).isoformat(), "zone": zone}
    except (ZoneInfoNotFoundError, ValueError, OverflowError):
        raise ValueError("Choose an unambiguous local time and a valid IANA time zone.") from None


def minor_units(text: str, digits: int) -> int:
    if not 0 <= digits <= 9 or not re.fullmatch(r"[0-9]{1,19}(?:\.[0-9]+)?", text):
        raise ValueError("Enter a positive decimal amount without separators.")
    whole, _, fraction = text.partition(".")
    if len(fraction) > digits:
        raise ValueError("Too many decimal places for this unit.")
    amount = int(whole + fraction.ljust(digits, "0"))
    if not 0 < amount <= 2**53 - 1:
        raise ValueError("Amount out of range for exact browser review.")
    return amount
