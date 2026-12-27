"""工具 › 模拟定位的后端（最小版）：把这台设备告诉成在某个经纬度，
或恢复它自己的真实位置。走苹果开发者工具服务（device/dvt.py，
SideInstaller 的 Location 页、Xcode 的 Simulate Location 用的就是它），
需要开发者磁盘镜像在设备上，和 JIT 一样（app.jit_device /
app.developer_device 负责）。

iOS 只在设定位置的那条连接还开着时保留模拟位置，隔一阵没再告诉它
也会掉。所以一条线程独占那条隧道、每 4 秒重发一次，静音保活
（awake.py）让 a-Shell 切到后台还继续跑。

上游 parity-2.6.0 的 location.py 还有地图、路线、收藏，这里全砍掉，
只留定点、恢复、保活重发、状态查询。接线（app.py）要给的只有：
一个 app 对象，带 developer_device(用途) 或现有的 jit_device()、
status(文字)；hand_over(隧道) 和 note(工具, 标题, error=…) 有就用，
没有时本模块自己做等效的（把 app.session 让出来、走 note_failure）。
"""

import math
import threading
import time

from . import awake
from .device import dvt, tcp
from .log import line as log

TITLE = "模拟定位"
RESEND = 4              # s between sends of a place that's held (StikDebug's)
FAILED = 3              # sends in a row: a connection that has died can still look open

CLOSED = ("保持模拟位置的连接断了，这台设备已回到自己的真实位置。"
          "重新设定位置即可继续。")


class LocationError(Exception):
    pass


def _point(at):
    """The (latitude, longitude) the page or a command sent, or an error in
    words."""
    if isinstance(at, (list, tuple)) and len(at) == 2 and all(
            isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
            for v in at) and -90 <= at[0] <= 90 and -180 <= at[1] <= 180:
        return float(at[0]), float(at[1])
    raise LocationError("这不是有效的经纬度。")


def _shown(point):
    return "%.5f, %.5f" % point


class Location:
    def __init__(self, app):
        self.app = app
        self.lock = threading.RLock()       # what's below
        self.sending = threading.Lock()     # one message at a time to the device; taken before `lock`, never after
        self.session = self.sim = None      # the tunnel and the service on it, while a place is held
        self.over = self.release = None     # what ends its thread, and what lets a-Shell stop again
        self.at = None                      # where the device is told it is
        self.since = None                   # monotonic time the place was first set, for `shown`

    # ------------------------------------------------------------ the page

    def shown(self):
        """What the page shows of it: {"active", "at", "since"}; `at` is
        [latitude, longitude] or None, `since` seconds held or None."""
        with self.lock:
            return {"active": self.sim is not None,
                    "at": list(self.at) if self.at else None,
                    "since": int(time.monotonic() - self.since) if self.since is not None else None}

    # ------------------------------------------------------------ what app gives

    def _device(self):
        """A session with the developer disk image on, from app: the
        generalised developer_device(TITLE) when app.py grows one, else
        today's jit_device() (same tunnel and image; only its download
        prompt still says JIT)."""
        developer = getattr(self.app, "developer_device", None)
        if callable(developer):
            return developer(TITLE)
        jit_device = getattr(self.app, "jit_device", None)
        if callable(jit_device):
            return jit_device()
        raise LocationError("模拟定位需要开发者磁盘镜像，但现在拿不到设备连接。")

    def _hand_over(self, s):
        """`s` is kept by this module from here on: the next task must open
        a tunnel of its own, not share (and close) this one."""
        hand_over = getattr(self.app, "hand_over", None)
        if callable(hand_over):
            hand_over(s)
            return
        lock = getattr(self.app, "session_lock", None)
        if lock is not None:
            with lock:
                if getattr(self.app, "session", None) is s:
                    self.app.session = None
        elif getattr(self.app, "session", None) is s:
            self.app.session = None

    def _note(self, error):
        """Says what happened with no task to show it in (the held
        connection died behind another app)."""
        note = getattr(self.app, "note", None)
        if callable(note):
            note("location", TITLE, error=error)
            return
        note_failure = getattr(self.app, "note_failure", None)
        if callable(note_failure):
            note_failure("location", TITLE, error)
        else:
            log("定位：%s" % error)

    # ------------------------------------------------------------ holding a place

    def _open(self):
        """The connection the location is held on, unless it's open."""
        if self.sim is not None:
            return
        s = self._device()
        status = getattr(self.app, "status", None)
        if callable(status):
            status("正在打开定位服务")
        sim = dvt.LocationSimulation.open(s)
        self._hand_over(s)
        with self.lock:
            self.session, self.sim = s, sim

    def _close(self, clear):
        """Lets go of the connection, and of a-Shell. `clear`: the device's
        own location is asked for first; the connection's end gives it back
        too."""
        with self.sending:
            with self.lock:
                sim, session, over, release = self.sim, self.session, self.over, self.release
                self.sim = self.session = self.over = self.release = None
            if over is not None:
                over.set()
            if sim is not None:
                if clear:
                    try:
                        sim.clear(timeout=5)
                    except Exception as e:
                        log("定位：没能恢复真实位置（%s）；连接断开后也会恢复" % e)
                sim.close()
            if session is not None:
                session.close()
        if release is not None:
            release()

    def _forget(self):
        """Nothing is held any more."""
        with self.lock:
            self.at = self.since = None

    def _send(self, point):
        with self.sending:
            if self.sim is None:
                raise tcp.TcpError("连接已关闭")
            self.sim.set(*point)
            with self.lock:
                self.at = point
                if self.since is None:
                    self.since = time.monotonic()

    def _put(self, point):
        """Tells the device it's at `point` and goes on telling it, in a
        thread: the connection is opened first when there's none. One that
        closed without a word is opened again."""
        while True:
            kept = self.sim is not None
            try:
                self._open()
                self._send(point)
                break
            except Exception:
                self._close(clear=False)
                if not kept:
                    self._forget()
                    raise
                log("定位：保持位置的连接已断开；正在重新打开")
        with self.lock:
            if self.over is None:
                self.over, self.release = threading.Event(), awake.hold()
                threading.Thread(target=self._keep, args=(self.over,), daemon=True,
                                 name="location").start()

    def _keep(self, over):
        """The thread that goes on telling the device where it is, every
        RESEND s, until it's `over`."""
        failed = 0
        while not over.wait(RESEND):
            with self.sending:
                with self.lock:
                    sim, point = self.sim, self.at
                    if over.is_set() or sim is None or point is None:
                        return
                error = None
                try:
                    sim.set(*point)
                except Exception as e:
                    error = e
                else:
                    failed = 0
            if error is None:
                continue
            failed += 1
            log("定位：重发位置失败（%s）" % error)
            if isinstance(error, tcp.TcpError) or failed >= FAILED:
                self._close(clear=False)
                self._forget()
                self._note(CLOSED)
                return

    # ------------------------------------------------------------ what tasks do

    def set(self, at, name=""):
        """Tells the device it's at `at` ([latitude, longitude]), called
        `name` where that's a place the page named. Opens the dedicated
        tunnel first when none is held; may ask for the disk image
        download, so it belongs in a task. Returns words for the page."""
        point = _point(at)
        self._put(point)
        log("定位：已设定模拟位置")
        return "位置已设为 %s。" % (name or _shown(point))

    def move(self, at, name=""):
        """`set` with no task, while the connection is open. None when it
        takes one (no connection held, or the send failed)."""
        if self.sim is None:
            return None
        try:
            point = _point(at)
            self._send(point)
        except LocationError:
            raise
        except Exception as e:
            log("定位：没能直接移动位置：%s" % e)
            return None
        return "位置已设为 %s。" % (name or _shown(point))

    def reset(self):
        """The device's own location again. Safe when nothing is held."""
        self._close(clear=True)
        self._forget()
        log("定位：已恢复真实位置")
        return "已恢复真实位置。这台设备正在使用自己的位置。"

    def shut(self):
        """siboot ends, or starts again into a new build."""
        if self.sim is not None:
            log("定位：siboot V 结束，恢复真实位置")
            self._close(clear=True)
            self._forget()
