"""Whether each pairing record has been proved to belong to this iPhone.

Ann: another iPhone's file used to read as "direct connection available"
because it merely held a Lockdown record. Each record now has its own
state -- verified here, refused here, or still to verify -- bound to the
record's own identity (HostID/certificates, RemotePairing identifier/key),
so replacing the file cannot inherit the old file's verdict. The UDID a
real connection proved is this iPhone's, and is kept as the yardstick for
the next import even when the pairing itself is forgotten.
"""

import hashlib
import json
import os
import threading

from .. import state

VERIFIED, REFUSED, PENDING = "verified", "refused", "pending"
LOCKDOWN, REMOTE = "lockdown", "remote"
_lock = threading.Lock()


def _path():
    return state.path("pairing-verification.json")


def _load():
    try:
        with open(_path(), "rb") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if not isinstance(d, dict):
        d = {}
    return {"device_udid": d.get("device_udid") if isinstance(d.get("device_udid"), str) else "",
            LOCKDOWN: d.get(LOCKDOWN) if isinstance(d.get(LOCKDOWN), dict) else {},
            REMOTE: d.get(REMOTE) if isinstance(d.get(REMOTE), dict) else {}}


def _save(d):
    state.write_private(_path(), json.dumps(d))


def raw():
    """The saved verdicts as bytes (None without), for an import's rollback."""
    try:
        with open(_path(), "rb") as f:
            return f.read()
    except OSError:
        return None


def restore(data):
    if data is None:
        try:
            os.remove(_path())
        except OSError:
            pass
    else:
        state.write_private(_path(), data)


def _digest(*parts):
    h = hashlib.sha256()
    for part in parts:
        if isinstance(part, str):
            part = part.encode()
        h.update(part or b"")
        h.update(b"\0")
    return h.hexdigest()


def fingerprint(record, kind):
    """What a verdict is bound to: this record, not the file's name."""
    if record is None:
        return ""
    if kind == LOCKDOWN:
        d = record.lockdown or {}
        return _digest(d.get("HostID"), d.get("SystemBUID"), d.get("HostCertificate"),
                       d.get("DeviceCertificate")) if d else ""
    if record.host is None:
        return ""
    return _digest(record.host.identifier, record.host.seed)


def states(record):
    """{lockdown, remote}: each record's state, None where it isn't held.
    siboot's own pairing was made with this iPhone in Settings, so its
    RemotePairing record is verified by construction."""
    out = {LOCKDOWN: None, REMOTE: None}
    if record is None:
        return out
    if record.lockdown is not None:
        out[LOCKDOWN] = PENDING
    if record.host is not None:
        out[REMOTE] = VERIFIED if not record.imported else PENDING
    with _lock:
        saved = _load()
    for kind in (LOCKDOWN, REMOTE):
        entry = saved[kind]
        if out[kind] is not None and entry.get("key") == fingerprint(record, kind) \
                and entry.get("state") in (VERIFIED, REFUSED, PENDING):
            out[kind] = entry["state"]
    return out


def state_of(record, kind):
    return states(record)[kind]


def verified_udid(record):
    """The UDID a verified record proved, or siboot's own peer's; "" while
    nothing has proved which iPhone this is. A file's own UDID never counts."""
    if record is not None and not record.imported and record.peer.udid:
        return record.peer.udid
    with _lock:
        saved = _load()
    for kind in (LOCKDOWN, REMOTE):
        entry = saved[kind]
        if record is not None and entry.get("key") == fingerprint(record, kind) \
                and entry.get("state") == VERIFIED and entry.get("udid"):
            return entry["udid"]
    return saved["device_udid"]


def known_udid(record=None):
    """This iPhone's UDID as far as it's actually known (see above)."""
    return verified_udid(record)


def mark(record, kind, verdict, udid=""):
    """Records `verdict` for one record of `record`. A verified UDID also
    becomes the yardstick later imports are measured against."""
    if record is None or verdict not in (VERIFIED, REFUSED, PENDING):
        return
    key = fingerprint(record, kind)
    if not key:
        return
    with _lock:
        d = _load()
        entry = {"key": key, "state": verdict}
        if udid:
            entry["udid"] = udid
        elif d[kind].get("key") == key and d[kind].get("udid"):
            entry["udid"] = d[kind]["udid"]
        d[kind] = entry
        if verdict == VERIFIED and udid:
            d["device_udid"] = udid
        _save(d)


def remember_device(udid):
    """A real connection read this iPhone's UDID: keep it as the yardstick."""
    if not udid:
        return
    with _lock:
        d = _load()
        if d["device_udid"] != udid:
            d["device_udid"] = udid
            _save(d)


def clear():
    """No verdicts carried over to another pairing. The proved UDID of this
    iPhone itself stays: it's what the next file is checked against."""
    with _lock:
        d = _load()
        _save({"device_udid": d["device_udid"], LOCKDOWN: {}, REMOTE: {}})
