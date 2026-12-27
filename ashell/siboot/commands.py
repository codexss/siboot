"""快捷指令用的基础命令（上游 parity-2.6.0 的 commands.py 里先搬这三个，
适配本地 app.py / web.py 现有的动作，命令名仍是 sibootv）：

    sibootv apps                    侧载应用列表，快到期的在前
    sibootv install APP [nightly]   装安装页里的一个应用
    sibootv install FILE | LINK     装一个 .ipa（文件或链接）
    sibootv pairing                 配对状态（只读）
    sibootv pairing save [FOLDER]   把配对文件存到文件夹
    sibootv pairing import FILE     导入配对文件
    sibootv pairing apps            把配对文件写入你的应用

siboot V 正在运行时，任务交给它做（页面上也能看到）；没运行时在本窗口
无页面做，和 `sibootv refresh` 一样：需要页面上回答的问题（重新登录、
选团队、开热点等）会被取消并说明，请打开 siboot V 在页面上做。

后台超时风险：快捷指令的「执行命令」不打开 a-Shell 时，后台命令能跑的
时间很短（上游实测约 10 秒），a-Shell 在后台还可能被 iOS 停住、拿不到
网络。apps / install / pairing apps 都要连设备、有的还要下载签名，通常
跑不完。快捷指令里请把「打开应用执行命令」设为是、保持 a-Shell 在前台
直到出结果；结果以命令输出的一行（apps 是多行列表）为准。本文件未经
真机验证。"""

import base64
import os
import time

from . import catalog, held, main
from .log import line as log

# 上游的五个名字，livecontainer 是二合一（LiveContainer + SideStore）；
# 本地多一个单独版 LiveContainer，用它自己的键名。
APPS = {"sideinstaller": catalog.SIDEINSTALLER, "sidestore": catalog.SIDESTORE,
        "livecontainer": catalog.LIVECONTAINER, "livecontainer-only": catalog.LIVECONTAINER_ONLY,
        "madeira": catalog.MADEIRA, "altstore": catalog.ALTSTORE}


class Usage(Exception):
    """不是 siboot V 认识的命令：显示用法。"""


class Refused(Exception):
    """命令做不了的原因，还没问过正在运行的 siboot V。"""


def run(argv, folder, there):
    """命令的退出状态。`folder`：输入命令时所在的文件夹，文件参数相对它；
    `there`：正在运行、能接任务的 siboot V，没有则为 None。"""
    try:
        return KNOWN[argv[0]](argv[1:], folder, there)
    except Usage:
        main.say(main.USAGE)
        return 2
    except Refused as why:
        main.say(str(why))
        return 1


def _file(words, folder):
    """命令指的文件：相对输入命令的文件夹，文件名可以不带引号分几段写。"""
    path = os.path.join(folder, os.path.expanduser(" ".join(words)))
    if not os.path.isfile(path):
        raise Refused("没有这个文件：%s。" % path)
    return path


# --------------------------------------------------------------------- apps

def listed(s):
    """应用列表，一行一个（load_apps 已按到期先后排好）。"""
    now = time.time()
    lines = []
    for a in s.get("apps") or []:
        left = (a["expires"] - now) / 86400
        days = "没有描述文件" if not a["expires"] else "已过期" if left <= 0 else \
            "不到一天" if left < 1 else "还剩 %d 天" % int(left)
        lines.append("%s：%s（%s）" % (a["name"], days, a["bundle_id"]))
    return "\n".join(lines) or "没有侧载应用。"


def apps(words, folder, there):
    failing = "无法读取应用"
    if words:
        raise Usage
    if there:
        return main.run_there(there, {"action": "apps"}, failing, listed)
    return main.run_here("apps", "正在读取应用", lambda x: x.load_apps(), failing, said=listed)


# ------------------------------------------------------------------ install

def _copy_in(app, path):
    """命令指的 .ipa：复制一份进来装，原文件不动（上游 custom_from_file，
    本地 app.py 没有这个函数，所以复制这步在这里做，之后走 set_custom）。"""
    from . import app as app_mod
    if not catalog.is_zip(path):
        raise app_mod.Failure("那个文件不是 IPA。")
    os.makedirs(catalog.downloads_dir(), exist_ok=True)
    part = os.path.join(catalog.downloads_dir(), app_mod.CUSTOM_PART)
    with open(path, "rb") as f, open(part, "wb") as to:
        while True:
            piece = f.read(4 << 20)
            if not piece:
                break
            to.write(piece)
    return app.set_custom(part)


def _install_here(prepare, failing):
    """没有 siboot V 运行时在本窗口装：`prepare(app)` 先把要装的选好
    （choose_build / set_custom / custom_from_link），再 start_install，
    跟到结束。页面上的问题没人回答，一律取消并说明（run_here 同款）。"""
    from . import app as app_mod
    held.start()
    main.loopback(True)
    app = app_mod.App()
    app.headless = True
    try:
        try:
            prepare(app)
            app.start_install()
        except Exception as e:
            main.say("%s：%s" % (failing, main.one_line(app_mod.words(e))))
            return 1

        def cancel(q):
            app.answer(q.get("id"), None)
            return q.get("title") or "一个问题"

        return main.follow(app.snapshot, cancel, failing, what=main.the_install)
    finally:
        app.drop_session()
        main.loopback(False)
        held.stop()


def install(words, folder, there):
    if not words:
        raise Usage
    build = APPS.get(words[0].lower())
    if build:
        if len(words) > 2 or words[1:] not in ([], ["nightly"], ["stable"]):
            raise Usage
        nightly = words[1:] == ["nightly"]
        if nightly and catalog.NIGHTLY not in catalog.channels(build):
            raise Refused("%s 没有每夜构建。" % catalog.NAMES[build])
        failing = "无法安装 %s" % catalog.NAMES[build]
        channel = catalog.NIGHTLY if nightly else catalog.STABLE
        if there:
            reply = there.ask("api/action", {"action": "choose", "build": build, "channel": channel},
                              timeout=8) or {}
            if reply.get("ok") is not True:
                raise Refused("%s：%s" % (failing, main.one_line(
                    reply.get("message") or "siboot V 没有响应。")))
            return main.run_there(there, {"action": "install"}, failing, what=main.the_install)
        return _install_here(lambda app: app.choose_build(build, channel), failing)
    if words[0].lower().startswith(("https://", "http://")) and len(words) == 1:
        failing, url = "无法安装这个 IPA", words[0]
        if there:
            # custom_link 是下载任务，下载完才轮到 install 这个 run。
            if main.run_there(there, {"action": "custom_link", "url": url}, failing, "") != 0:
                return 1
            return main.run_there(there, {"action": "install"}, failing, what=main.the_install)
        return _install_here(lambda app: app.custom_from_link(url), failing)
    path = _file(words, folder)
    failing = "无法安装这个 IPA"
    if there:
        # 本地 web.py 没有上游的 custom_file 动作，正在运行的那份没法按
        # 路径收文件；页面上选文件走的是上传。明说，不假装装了。
        raise Refused("%s：siboot V 正在运行，文件安装请在它的页面上选这个 IPA，"
                      "或先关闭 siboot V 再用命令装。" % failing)
    return _install_here(lambda app: _copy_in(app, path), failing)


# ------------------------------------------------------------------ pairing

def _at_once(job, failing):
    """不用连设备的事，没有 siboot V 运行时也直接做（上游同款）。"""
    from . import app as app_mod
    try:
        main.say(job(app_mod.App()))
    except (app_mod.Failure, OSError) as why:
        raise Refused("%s：%s" % (failing, app_mod.words(why)))
    return 0


def _status():
    """配对状态，只读本地记录，不连设备、不打印 UDID 和任何密钥。"""
    from .pairing import flow
    record = flow.load_record()
    if record is None:
        if flow.can_self_pair():
            return "未配对：打开 siboot V，在「工具 › 配对」里配对，或用 sibootv pairing import 导入配对文件。"
        return "未配对：这台设备需要电脑做好的配对文件，用 sibootv pairing import 导入。"
    kinds = []
    if record.host is not None:
        kinds.append("RemotePairing 记录")
    if record.lockdown is not None:
        kinds.append("lockdown 记录")
    source = "导入的文件「%s」" % record.imported if record.imported else "本机自配对"
    route = "可以免回环直连" if record.lockdown is not None else "没有 lockdown 记录，走回环连接"
    name = record.peer.name if record.peer and record.peer.name else ""
    return "已配对%s：%s，%s，%s。" % ("（%s）" % name if name else "", " 和 ".join(kinds) or "记录不完整",
                                       source, route)


def pairing(words, folder, there):
    if not words:
        main.say(_status())
        return 0
    if words == ["apps"]:
        failing = "无法把配对文件写入你的应用"
        if there:
            return main.run_there(there, {"action": "write_pairing"}, failing)
        return main.run_here("pairing", "正在写入配对", lambda x: x.write_pairing(), failing)
    if words[:1] == ["save"]:
        to = os.path.join(folder, os.path.expanduser(" ".join(words[1:]) or "."))
        if not os.path.isdir(to):
            raise Refused("没有这个文件夹：%s。" % to)

        def saved(file):
            with open(os.path.join(to, file["name"]), "wb") as f:
                f.write(base64.b64decode(file["data"]))
            log("配对：命令保存了配对文件 %s" % file["name"])
            return ("已保存 %s。谁拿到它谁就能在这台设备上装应用、读应用数据：用完请删掉。"
                    % file["name"])

        if there:
            # 问正在运行的那份要，不另起一个 App（它会动页面选好的 IPA）。
            reply = there.ask("api/action", {"action": "export_pairing"}, timeout=8) or {}
            if reply.get("ok") is not True or not reply.get("file"):
                raise Refused("无法保存配对文件：%s" % main.one_line(
                    reply.get("message") or "siboot V 没有响应。"))
            try:
                main.say(saved(reply["file"]))
            except OSError as why:
                raise Refused("无法保存配对文件：%s" % why)
            return 0
        return _at_once(lambda app: saved(app.export_pairing()), "无法保存配对文件")
    if words[:1] == ["import"] and len(words) > 1:
        path = _file(words[1:], folder)
        with open(path, "rb") as f:
            request = {"action": "import_pairing", "name": os.path.basename(path),
                       "data": base64.b64encode(f.read()).decode()}
        failing = "无法导入配对文件"
        if there:
            return main.run_there(there, request, failing)
        return _at_once(lambda app: app.import_pairing(request["name"], request["data"]), failing)
    raise Usage


KNOWN = {"apps": apps, "install": install, "pairing": pairing}
