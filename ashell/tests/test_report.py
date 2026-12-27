"""报告问题：日志里抹掉什么、GitHub 链接登录页装得下、装不下的粘贴，
和 anisette 客户端配置的读写。

    python3 -I tests/test_report.py"""

import base64
import json
import os
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_tools import Case  # noqa: E402
from siboot import log, report, state  # noqa: E402
from siboot.apple import anisette  # noqa: E402
from siboot.redact import redact  # noqa: E402


class Redact(unittest.TestCase):
    def test_what_goes_and_what_stays(self):
        for before, after in (
                ("sources: https://user:pw@host.example:8443/a/b.json?token=secret&x=1: HTTP 404",
                 "sources: https://host.example:8443/a/b.json?‹已抹掉›: HTTP 404"),
                ("got https://a.b/c.ipa#frag.", "got https://a.b/c.ipa#‹已抹掉›."),
                ("got a.b/c d.ipa?sig=1", "got a.b/c d.ipa?‹已抹掉›"),
                ("really? yes: why?", "really? yes: why?"),
                ("for tommy@example.com, and ab@x.org", "for t***y@example.com, and a***@x.org"),
                ("device 00008120-001A2B3C4D5E6F70 answers", "device 00008120-…6F70 answers"),
                ("team: Ann Example (TEAM123456)", "team: ‹姓名› (TEAM123456)"),
                ("团队：张三 (TEAM123456)", "团队：‹姓名› (TEAM123456)"),
                ("signing with Apple Development: Ann Example (9ABCDEFGHI) (12AB)",
                 "signing with Apple Development: ‹姓名› (9ABCDEFGHI) (12AB)"),
                ("device: 10.7.0.1:49152 refused", "device: 10.7.0.1:49152 refused")):
            self.assertEqual(redact(before), after)

    def test_every_line_goes_through_it(self):
        log.line("a link: https://a.b/c?key=secret")
        self.assertTrue(log.recent()[-1].endswith("a link: https://a.b/c?‹已抹掉›"))


class Issues(Case):
    def log_of(self, n):
        self.patch(report, "_log_lines",
                   lambda: ["12:00:00.000Z line %d of the log, about this long" % i for i in range(n)])

    def fields(self, link):
        self.assertTrue(link.startswith("https://github.com/vaeann/siboot/issues/new?"))
        self.assertLessEqual(report._signed_in_length(link), report.LONGEST_LINK)
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).items()}

    def test_a_short_log_goes_in_the_link(self):
        self.log_of(12)
        got = self.act("report", description="装不上 & 点了没反应", **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertIsNone(got["paste"])
        self.assertEqual((f["title"], f["labels"]), ("装不上 & 点了没反应", "bug"))
        self.assertIn("line 11 of the log", f["body"])
        self.assertIn("- **siboot V：** ", f["body"])
        folder = os.path.join(state.exports(), "Reports")
        for n in range(8):
            open(os.path.join(folder, "siboot-report-2026-01-0%d-000000.txt" % (n + 1)), "w").close()
        self.act("report", description="又装不上了", **{"as": "issue"})
        saved = sorted(os.listdir(folder), reverse=True)
        self.assertEqual(len(saved), report.KEPT)
        with open(os.path.join(folder, saved[0]), encoding="utf-8") as fh:
            self.assertIn("又装不上了", fh.read())

    def test_a_long_one_is_pasted(self):
        self.log_of(400)
        self.siboot.i["run"].update(error="连接被断开了。再试一次。", steps=[{"key": "sign", "title": "为应用签名",
                                                                             "state": "failed"}])
        got = self.act("report", description="12:00:00.000Z 粘进来的一行日志", **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertEqual(f["title"], "停在「为应用签名」：连接被断开了")
        self.assertIn("粘在这行下面", f["body"])
        self.assertIn("line 399 of the log", f["body"])
        self.assertIn("line 0 of the log", got["paste"])
        self.assertLessEqual(report._length(f["body"] + got["paste"]), 65536)

    def test_text_the_link_has_no_room_for(self):
        """中文在登录链接里一个字约占 15 个位置。"""
        self.log_of(3000)
        written = "安装失败了请帮忙" * 400
        self.siboot.i["run"]["error"] = "错误" * 300
        got = self.act("report", description=written, **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertIn("太长装不进链接", f["body"])
        self.assertIn(written, got["paste"])
        self.assertIn("错误" * 300, got["paste"])
        self.assertIn("因长度略去", got["paste"])
        self.assertIn("line 2999 of the log", got["paste"])
        self.assertLessEqual(report._length(f["body"] + got["paste"]), 65536)

    def test_what_the_page_shows_and_the_file(self):
        shown = self.act("report")
        self.assertEqual(shown["details"][0][0], "siboot V")
        self.assertIn("客户端配置", dict(shown["details"]))
        file = self.act("report", description="装不上", **{"as": "file"})["file"]
        self.assertTrue(file["name"].endswith(".txt"))
        self.assertIn("装不上", base64.b64decode(file["data"]).decode())


class ClientConfig(Case):
    def test_save_read_export_import(self):
        fields = {"clientInfo": "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1>",
                  "userAgent": "AuthKit/1 (Macintosh; OS X 10.12.6)", "customLocale": "zh_CN"}
        got = self.act("anisette_client", fields=fields)
        self.assertTrue(got["ok"], got)
        self.assertEqual(anisette.client_config(), fields)
        self.assertEqual(anisette.claims(), (anisette.CUSTOM,))
        info = anisette.claim_info(anisette.CUSTOM, {"client_info": "<x>", "user_agent": "y"})
        self.assertEqual(info["client_info"], fields["clientInfo"])
        exported = self.act("anisette_export")["file"]
        self.assertEqual(exported["name"], "anisette-config.json")
        data = base64.b64decode(exported["data"])
        self.assertEqual(json.loads(data), fields)
        self.assertEqual(anisette.read_config(data), fields)
        # SideStore 的别名也读。
        self.assertEqual(anisette.read_config(b'{"client_info": "<a>", "locale": "zh_CN"}'),
                         {"clientInfo": "<a>", "customLocale": "zh_CN"})
        with self.assertRaises(ValueError):
            anisette.read_config(b'{"nope": 1}')
        # 重置：自己的值不存，回到默认两条路。
        self.act("anisette_client", fields={})
        self.assertEqual(anisette.client_config(), {})
        self.assertEqual(anisette.claims(), anisette.CLAIMS)
        own = json.loads(base64.b64decode(self.act("anisette_export")["file"]["data"]))
        self.assertEqual(own, {"clientInfo": anisette.CURRENT_MAC_CLIENT_INFO,
                               "userAgent": anisette.CURRENT_MAC_USER_AGENT})

    def test_headers_carry_the_config(self):
        anisette.configure({"customDeviceID": "DEVICE-ID", "customLocalUserID": "LOCAL-ID",
                            "customSerialNumber": "SERIAL", "customRoutingInfo": "12345",
                            "customLocale": "zh_CN", "customTimeZone": "Asia/Shanghai"})
        a = anisette.Anisette("https://ani.example", {"client_info": "<x>", "user_agent": "y"})
        self.assertEqual((a.device_id(), a.local_user()), ("DEVICE-ID", "LOCAL-ID"))
        h = anisette.Headers("machine", "otp", "17106176", a.device_id(), a.config)
        pairs = dict(h.pairs())
        self.assertEqual(pairs["X-Apple-I-SRL-NO"], "SERIAL")
        self.assertEqual(pairs["X-Apple-I-TimeZone"], "Asia/Shanghai")
        self.assertEqual(h.routing_info, "12345")
        self.assertEqual(h.cpd()["loc"], "zh_CN")

    def test_what_a_header_cant_hold(self):
        got = self.act("anisette_client", fields={"clientInfo": "中文"})
        self.assertFalse(got["ok"])
        self.assertEqual(anisette.client_config(), {})


if __name__ == "__main__":
    unittest.main()
