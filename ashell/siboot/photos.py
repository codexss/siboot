"""Saving an image to Photos, for the Home Screen shortcut's icon.

a-Shell and a-Shell mini both declare NSPhotoLibraryAddUsageDescription
(holzschu/a-shell's two Info.plists, checked 2026-12-28), so iOS lets the
process add to the library, asking the first time. That key is checked
again here before anything is called: without it iOS ends the app for
asking, and an older a-Shell is not worth that. Where Photos can't be
used, web.py keeps the icon in Files instead, as before.

UIImageWriteToSavedPhotosAlbum is the whole write: no block to build
through ctypes, and it puts the permission question itself the first
time. Whether it may is read from PHPhotoLibrary first, so a refusal is
known before, and after that first question the status is waited on:
granted, the write that asked has saved the icon; refused, it hasn't.
"""

import ctypes
import time

from . import ashell
from .log import line as log
from .objc import ID, ObjC

ADD_ONLY = 1                    # PHAccessLevelAddOnly
NOT_DETERMINED, RESTRICTED, DENIED, AUTHORIZED, LIMITED = 0, 1, 2, 3, 4
ASK_WAIT = 90                   # s for the first permission question to be answered


def save(path):
    """The image at `path` into Photos: "saved", "denied" (Photos access
    is off for a-Shell), or "unavailable" (not a-Shell, no usage key, or
    the write couldn't be made)."""
    if not ashell.is_ashell():
        return "unavailable"
    try:
        o = ObjC("UIKit", "Photos")
        pool = o.pool()
        try:
            bundle = o.call(ID, o.cls("NSBundle"), "mainBundle")
            if not o.call(ID, bundle, "objectForInfoDictionaryKey:",
                          (ID, o.string("NSPhotoLibraryAddUsageDescription"))):
                log("photos: a-Shell declares no photo library use; keeping the icon in Files")
                return "unavailable"
            status = _status(o)
            if status in (RESTRICTED, DENIED):
                return "denied"
            image = o.call(ID, o.cls("UIImage"), "imageWithContentsOfFile:", (ID, o.string(path)))
            if not image:
                return "unavailable"
            o.call(ID, image, "retain")
        finally:
            o.drain(pool)
        try:
            # The write, and the permission question it may put, belong on
            # the main thread (objc.py).
            o.main(lambda: _write(o, image))
        finally:
            o.call(None, image, "release")
        if status in (AUTHORIZED, LIMITED):
            return "saved"
        # Not asked before: the write asked. Wait for the answer.
        end = time.monotonic() + ASK_WAIT
        while time.monotonic() < end:
            time.sleep(0.25)
            status = _status(o)
            if status in (AUTHORIZED, LIMITED):
                return "saved"
            if status in (RESTRICTED, DENIED):
                return "denied"
        log("photos: the permission question went unanswered; keeping the icon in Files")
        return "unavailable"
    except Exception as e:
        log("photos: saving the icon failed (%s); keeping it in Files" % e)
        return "unavailable"


def _status(o):
    pool = o.pool()
    try:
        return o.call(ctypes.c_long, o.cls("PHPhotoLibrary"), "authorizationStatusForAccessLevel:",
                      (ctypes.c_long, ADD_ONLY))
    finally:
        o.drain(pool)


def _write(o, image):
    uikit = ctypes.CDLL("/System/Library/Frameworks/UIKit.framework/UIKit")
    write = uikit.UIImageWriteToSavedPhotosAlbum
    write.restype, write.argtypes = None, [ID, ID, ID, ID]
    write(image, None, None, None)
