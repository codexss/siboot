"""设置 › 日志 › 报告问题，照 SideInstaller 的：用户写了什么、siboot V
现在什么状态（版本、iOS、型号、怎么连的、停在哪一步）、脱敏后的日志。
存成文件放「文件」里，也能打开一个填好的 GitHub 报告。

GitHub 链接带不了文件，链接还有长度上限：没登录的浏览器会被送去登录页，
整个链接都在里面，约 6.6 KB 起就失败。日志太长装不下时复制一份，
让用户粘在链接填好的内容下面。"""

import datetime
import os
import platform
import re
import urllib.parse

from . import REPOSITORY, VERSION, ashell, catalog, owncert, state
from .apple import anisette
from .pairing import netinfo
from .redact import redact

LONGEST_LINK = 6000             # 登录页拿到的长度
# GitHub 上限 65,536 字；剩下的留给用户自己加。
LONGEST_BODY = 62000
KEPT = 5                        # 保存的报告文件数
LOG_LINES = 400                 # 和页面日志一样，只带最后这些行


def details(app):
    """[(是什么, 现在怎样)]，中文，给报告用。不带 Apple ID、设备名、UDID。"""
    with app.lock:
        d, run, choice = dict(app.i["device"]), dict(app.i["run"]), app.i["choice"]
        mobile, account = app.i["mobile"]["on"], dict(app.i["account"])
    failed = next((s["title"] for s in run["steps"] if s["state"] == "failed"), "") if run["error"] else ""
    build = run["build"] or (choice or {}).get("build") or catalog.SIDEINSTALLER
    links, server = netinfo.links(), anisette.chosen()
    on = lambda v: "开" if v else "关"
    reach = {"ready": "免回环直连可用", "hotspot": "免回环，需开启热点", "none": "走回环"}
    try:
        model = os.uname().machine
    except (OSError, AttributeError):
        model = ""
    return [(k, v) for k, v in (
        ("siboot V", VERSION),
        ("运行环境", "%s，Python %s" % (ashell.app_name(), platform.python_version())),
        ("iOS", d.get("ios") or ashell.ios_text() or "未知"),
        ("设备", model or d.get("model") or "未知"),
        ("应用", "导入的 IPA" if build == catalog.CUSTOM else catalog.NAMES.get(build, build)),
        ("停在", failed),
        ("连接", reach.get(app._direct_status(), "未检查")),
        ("回环", "未检查" if d.get("vpn") is None else on(d["vpn"]) + ("，" + d["via"] if d.get("via") else "")),
        ("Wi-Fi", on(links.wifi) if links.known else "未知"),
        ("蜂窝数据", on(links.mobile) if links.known else "未知"),
        ("蜂窝数据模式", on(mobile)),
        ("配对文件", "没有" if not d.get("paired") else "导入的" if d.get("imported") else "本机配对的"),
        ("开发者模式", "未知" if d.get("devmode") is None else on(d["devmode"])),
        ("Apple ID", "免费" if account["free"] else "付费" if account["free"] is False else
         "已登录" if account["email"] else "还没登录"),
        ("签名方式", "导入的证书" if owncert.chosen() else "Apple ID"),
        # 自定义服务器可能是用户自己的，只说自定义不写地址。
        ("Anisette", "自动" if not server else urllib.parse.urlsplit(server).hostname
         if server in anisette.SERVERS else "自定义服务器"),
        ("客户端配置", "自定义" if anisette.client_config() else "默认")) if v]


def _log_lines():
    """日志最后 LOG_LINES 行，逐行脱敏（旧日志行写入时还没脱敏）。"""
    return [redact(line) for line in state.read_text("siboot.log").splitlines()[-LOG_LINES:]]


def _length(text):
    """GitHub 怎么数：浏览器把换行发成两个字。"""
    return len(text) + text.count("\n")


def _capped(text, limit):
    return text if len(text) <= limit else text[:max(0, limit)] + " …"


def _fenced(text):
    longest = max(map(len, re.findall("`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return "%stext\n%s\n%s\n" % (fence, text, fence)


def _folded(summary, content):
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
        summary = summary.replace(a, b)
    return "<details><summary>%s</summary>\n\n%s\n</details>\n" % (summary, content)


class Report:
    def __init__(self, app, description=""):
        with app.lock:
            run, task = app.i["run"], app.i["task"] or {}
            self.error = redact(run["error"] or task.get("error") or "")
        self.details = details(app)
        self.stopped_at = dict(self.details).get("停在", "")
        self.lines = _log_lines()
        self.written = redact(description.strip())
        self.created = datetime.datetime.now()

    @property
    def file_name(self):
        return "siboot-report-%s.txt" % self.created.strftime("%Y-%m-%d-%H%M%S")

    def text(self):
        """全部内容，保存的文件就是这样。"""
        out = "siboot V 问题报告\n生成时间 %s\n\n## 发生了什么\n\n%s\n\n## 详情\n\n" % (
            self.created.isoformat(timespec="seconds"), self.written)
        out += "".join("%s：%s\n" % d for d in self.details)
        if self.error:
            out += "报错：%s\n" % self.error
        out += "\n## 日志（%d 行，已脱敏）\n\n%s\n" % (len(self.lines), "\n".join(self.lines))
        return out

    def save(self):
        """文件放「文件」里，只留最新几个：返回「文件」里显示的位置。"""
        folder = os.path.join(state.exports(), "Reports")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, self.file_name), "w", encoding="utf-8") as f:
            f.write(self.text())
        for old in sorted((n for n in os.listdir(folder) if n.startswith("siboot-report-")), reverse=True)[KEPT:]:
            os.remove(os.path.join(folder, old))
        return "我的 iPhone › %s › siboot › Reports" % ashell.app_name()

    # GitHub 报告。先缩日志尾巴，再缩描述、报错和标题：中文在登录链接里
    # 一个字约占 15 个位置，几样都可能要缩。复制的那份带全被缩掉的。

    def issue(self):
        """(链接, 要粘进去的内容或 None)。"""
        link = self._link(self._title(), self._body(self.written, None))
        if _signed_in_length(link) <= LONGEST_LINK:
            return link, None
        tail, kept, error, title = min(15, len(self.lines)), len(self.written), None, 80
        while True:
            cut = kept < len(self.written)
            shown = self.written if not cut else self.written[:kept] + " …（全文粘在下面）" if kept else \
                "（太长装不进链接：粘在下面。）"
            body = self._body(shown, tail, error)
            link = self._link(self._title(title), body)
            if _signed_in_length(link) <= LONGEST_LINK or title <= 30:
                lost = error is not None and len(self.error) > error
                return link, self._paste(cut, lost, LONGEST_BODY - _length(body))
            if tail:
                tail = max(0, tail - 5)
            elif kept:
                kept = kept // 2 if kept > 100 else 0
            elif self.error and error != 0:
                error = 150 if error is None or error > 150 else 0
            else:
                title = 30

    @staticmethod
    def _link(title, body):
        return "https://github.com/%s/issues/new?%s" % (REPOSITORY, urllib.parse.urlencode(
            {"title": title, "body": body, "labels": "bug"}, quote_via=urllib.parse.quote, safe=""))

    def _title(self, limit=80):
        """写的第一行，前面带停在哪一步。粘进来的日志行当标题没用：
        那时用报错的第一句。"""
        first = (self.written.splitlines() or [""])[0]
        if self.error and re.match(r"\s*\d{1,2}:\d{2}:\d{2}\.\d{3}", first):
            first = re.split(r"(?<=[。！？])|(?<=[.!?])\s|\n", self.error)[0].rstrip(".。")
        first = first if len(first) <= limit else first[:limit - 1] + "…"
        return "停在「%s」：%s" % (self.stopped_at, first) if self.stopped_at else first

    def _body(self, written, tail, error=None):
        """`tail`：带日志最后几行，整份日志另外粘；None 是全带、不用粘。"""
        out = "### 发生了什么\n\n%s\n\n### 详情\n\n" % written
        out += "".join("- **%s：** %s\n" % d for d in self.details)
        if self.error:
            said = self.error.replace("\n", " ")
            out += "- **报错：** %s\n" % ("（太长装不进链接：粘在下面）" if error == 0 else
                                          said if error is None else _capped(said, error))
        out += "\n### 日志\n\n"
        if tail is None:
            return out + _folded("%d 行，已脱敏" % len(self.lines), _fenced("\n".join(self.lines)))
        if tail:
            out += _folded("最后 %d 行，共 %d 行" % (tail, len(self.lines)),
                           _fenced("\n".join(_capped(line, 300) for line in self.lines[-tail:]))) + "\n"
        return out + ("报告文件 `%s` 里有全部内容：「文件」› 我的 iPhone › %s › siboot › Reports。\n\n"
                      "📋 **siboot V 已复制完整日志（%d 行）。粘在这行下面：**\n\n"
                      % (self.file_name, ashell.app_name(), len(self.lines)))

    def _paste(self, written, error, room):
        """粘在正文下面的，至多 `room` 长：被链接缩掉的报错和描述
        （描述占三分之一，万一它就是日志本身）、日志（装不下带最新的）。"""
        parts = ["### 报错全文\n\n%s\n" % _capped(self.error, 4000)] if error else []
        if written:
            parts.append("### 发生了什么全文\n\n%s\n" % _capped(self.written, room // 3))
        left = room - 300 - sum(map(_length, parts))
        kept, size = [], 0
        for line in reversed(self.lines):
            if size + _length(line) + 2 > left:
                break
            kept.insert(0, line)
            size += _length(line) + 2
        log = "### 完整日志\n\n"
        if len(kept) < len(self.lines):
            log += "前面 %d 行因长度略去；报告文件里有。\n\n" % (len(self.lines) - len(kept))
        log += _folded("%d 行，已脱敏" % len(kept), _fenced("\n".join(kept)))
        parts.append(log)
        return "\n".join(parts)


def _signed_in_length(link):
    """GitHub 登录页链接有多长：路径和查询串转义进 `return_to`，
    这几个字符每个多占两个位置。"""
    rest = link[len("https://github.com"):]
    return 60 + len(rest) + 2 * sum(map(rest.count, "%&=/?"))
