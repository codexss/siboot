"""What keeps a-Shell running while siboot installs or a tool works.

    python3 -I tests/test_awake.py"""

import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_tools  # noqa: E402
from siboot import app as app_mod, ashell, awake  # noqa: E402
from siboot.pairing import flow  # noqa: E402


class Awake(test_tools.Case):
    """What keeps a-Shell running for work started on the page."""

    def setUp(self):
        super().setUp()
        self.audio = []
        self.patch(ashell, "is_ashell", lambda: True)
        self.patch(awake, "hold", self.hold)

    def hold(self):
        self.audio.append("on")
        return lambda: self.audio.append("off")

    def test_a_tool_works_on_behind_another_app(self):
        during = []
        self.siboot.spawn_task("jit", "Open with JIT", lambda a: during.extend(self.audio))
        self.ended()
        self.assertEqual((during, self.audio), (["on"], ["on", "off"]))

    def test_an_install_too(self):
        during = []
        self.patch(self.siboot, "install_run", lambda c, custom: during.extend(self.audio) or {"title": "Installed"})
        self.siboot.start_install()
        self.until(lambda: not self.siboot.busy(), "the install")
        self.assertEqual((during, self.audio), (["on"], ["on", "off"]))

    def test_one_that_fails_lets_go(self):
        def job(a):
            raise app_mod.Failure("No.")
        self.siboot.spawn_task("jit", "Open with JIT", job)
        self.assertEqual(self.ended()["error"], "No.")
        self.assertEqual(self.audio, ["on", "off"])

    def test_not_what_nobody_asked_for(self):
        self.siboot.spawn_task("certs", "Reading the certificates", lambda a: None, quiet=True)
        self.ended()
        self.siboot.spawn_task("certs", "Checking SideStore's certificate", lambda a: None)
        self.ended()
        self.siboot.headless = True
        self.siboot.spawn_task("apps", "Refresh", lambda a: None)
        self.ended()
        self.assertEqual(self.audio, [])

    def test_pairing_has_the_picture_in_picture_instead(self):
        """Its audio is the Picture in Picture's from the pairing on until the
        page is back in front."""
        seen, paired = [], threading.Event()
        self.patch(flow, "can_self_pair", lambda: True)
        self.patch(self.siboot, "pairing_network", lambda: None)
        self.patch(self.siboot, "ask", lambda *a, **k: True)

        def run(on_event, cancel):
            self.siboot.seen()                  # a poll before Settings is in front
            seen.append(list(self.audio))
            raise flow.Failed("Settings closed.")
        self.patch(flow, "run", run)

        def job(a):
            try:
                a.pair_now()
            except app_mod.Failure:
                pass
            seen.append(list(self.audio))
            paired.set()
            self.until(lambda: len(self.audio) == 3, "the page back in front")
        self.siboot.spawn_task("pairing", "Pair", job)
        paired.wait(5)
        self.siboot.seen()
        self.ended()
        self.siboot.seen()                      # nothing runs any more
        self.assertEqual((seen, self.audio), ([["on", "off"]] * 2, ["on", "off", "on", "off"]))


if __name__ == "__main__":
    unittest.main()
