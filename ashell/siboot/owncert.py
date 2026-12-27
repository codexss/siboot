"""工具 › 证书 › 自己的证书：用户导入的证书和描述文件，代替 Apple ID
签名（SideInstaller 的 ImportedCertificates 及其核心的 identity.rs）：
付费开发者账号的开发或分发证书（有效期一年），或企业证书。完全不问
Apple：描述文件已经写明团队、App ID、设备和权限，所以不用登录、不用
注册 App ID 或设备，应用的有效期到描述文件或证书到期为止，不是 7 天。

这和证书页上「来自其他设备」的导入不是一回事：那个是同一个 Apple ID
在另一台设备导出的 .p12，还要登录这个 Apple ID 核对；这个是现成的
个人/企业/付费证书 .p12 加它的描述文件，不走 Apple ID。

`inspect` 先读一遍再决定留不留，iOS 不会安装它签的应用的，一律拒绝。
留下的是一份 siboot V 自己的私有文件（certificates/<id>.json），装着
证书、私钥和描述文件：.p12 的密码只用来打开一次，不保存。"""

import base64
import hashlib
import io
import json
import os
import re
import zipfile

from . import crypto, der, devicekind, install, state
from .log import line as log
from .sign import bundle, p12

FOLDER = "certificates"
# 描述文件允许它签的应用怎么装：列出的设备、可调试；列出的设备；任何
# 设备（企业内部）；只能经 App Store。
DEVELOPMENT, ADHOC, ENTERPRISE, APPSTORE = "development", "adhoc", "enterprise", "appstore"
KINDS = {DEVELOPMENT: "开发", ADHOC: "Ad Hoc", ENTERPRISE: "企业", APPSTORE: "App Store"}
GROUPS = "com.apple.security.application-groups"
SIDESTORE_GROUP = "group.com.SideStore.SideStore"
NOT_A_PAIR = "这个 .zip 里没有 .p12 和 .mobileprovision。"
MOST = 4 << 20      # 证书、描述文件或卖家给的 zip 都远比这小


class CertificateError(Exception):
    pass


class WrongPassword(CertificateError):
    def __init__(self):
        super().__init__("这个密码打不开这个 .p12 文件。")


def _strings(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _text(v):
    return v if isinstance(v, str) else ""


class Pair:
    """一张证书（DER）连同它的私钥和随它一起来的证书（`others`），加一份
    描述文件（`der`）。`id`：同一张证书配同一 App ID 的描述文件（比如续
    期的）id 相同，新的顶替旧的。"""

    def __init__(self, cert, key, others, profile):
        self.cert, self.key, self.others, self.der = cert, key, others, profile
        self.facts = der.cert_info(cert)
        name = lambda oid: der.name_value(self.facts.subject, oid) or ""
        self.name, self.cert_team, self.cert_team_name = name("2.5.4.3"), name("2.5.4.11"), name("2.5.4.10")
        self.serial = der.read(self.facts.serial)[0].content.hex().upper().lstrip("0")
        try:
            p = bundle.profile_plist(profile)
        except bundle.BundleError:
            raise CertificateError("这不是描述文件（.mobileprovision）。")
        self.entitlements = p.get("Entitlements")
        app_id = self.entitlements.get("application-identifier") if isinstance(self.entitlements, dict) else None
        self.team = next(iter(_strings(p.get("TeamIdentifier")) + _strings(p.get("ApplicationIdentifierPrefix"))), "")
        if not self.team or not isinstance(app_id, str) or "." not in app_id:
            raise CertificateError("这个描述文件没有写明团队或 App ID。")
        # 第一段是团队，或老账号的 App ID 前缀；其余是 `*`、`com.example.*` 或一个完整的包名。
        self.prefix, self.pattern = app_id.split(".", 1)
        self.id = hashlib.sha256(cert + app_id.encode()).hexdigest()[:16]
        self.profile_name, self.team_name = _text(p.get("Name")), _text(p.get("TeamName"))
        self.devices, self.all_devices = _strings(p.get("ProvisionedDevices")), p.get("ProvisionsAllDevices") is True
        self.kind = ENTERPRISE if self.all_devices else APPSTORE if not self.devices else \
            DEVELOPMENT if self.entitlements.get("get-task-allow") is True else ADHOC
        self.platforms = _strings(p.get("Platform"))
        self.certificates = [c for c in p.get("DeveloperCertificates") or [] if isinstance(c, bytes)]
        self.created, self.profile_expires = install._unix(p.get("CreationDate")), install._unix(p.get("ExpirationDate"))

    @property
    def expires(self):
        """用它签名到什么时候为止：先到期的那个。"""
        return min(self.facts.not_after, self.profile_expires or self.facts.not_after)

    @property
    def wildcard(self):
        return self.pattern.endswith("*")

    def covers(self, udid):
        return self.all_devices or any(d.lower() == udid.lower() for d in self.devices)

    def needs_trust(self):
        """iOS 打开它签的应用前要不要先信任开发者：企业证书要，免费
        Apple ID 的 7 天描述文件也要（从别的 App 导出的证书可能带着）。
        付费账号的 iOS 自己核对。"""
        return self.kind == ENTERPRISE or (
            self.kind == DEVELOPMENT and 0 < self.profile_expires - self.created < 8 * 86400)

    def developer(self):
        """iOS 在哪个名字下信任企业证书签的应用。"""
        return self.cert_team_name or self.team_name

    def problem(self, now):
        """为什么它签的应用装不上，没有问题返回 None。"""
        if self.cert not in self.certificates:
            return "这个描述文件不是为这张证书做的。请用列出了这张证书的那个描述文件。"
        if self.kind == APPSTORE:
            return ("这是 App Store 的描述文件：iOS 只接受从 App Store 或 TestFlight 装的、用它签名的应用。"
                    "请用开发、Ad Hoc 或企业的描述文件。")
        if self.platforms and "iOS" not in self.platforms:
            return "这个描述文件不是给 iOS 的。"
        if self.profile_expires and self.profile_expires <= now:
            return "这个描述文件已经过期了。"
        if self.facts.not_after <= now:
            return "这张证书已经过期了。"
        if self.chain() is None:
            return ("siboot V 看不出这张证书是谁签发的，iOS 不会信任用它签名的应用。"
                    "请重新导出 .p12，并把签发它的证书一起带上。")
        return None

    def chain(self):
        """到 Apple 根证书为止的证书链：siboot V 自带的 Apple 中间证书，
        不然用 .p12 里一起来的那张。都不是签发它的，返回 None。"""
        try:
            return install.chain(self.cert)
        except install.InstallError:
            pass
        for c in self.others:
            try:
                info = der.cert_info(c)
            except ValueError:
                continue
            if info.subject == self.facts.issuer:
                roots = [r for r in map(install._cert, install.ROOTS) if der.cert_info(r).subject == info.issuer]
                return [c] + roots[:1]
        return None

    def groups(self):
        """描述文件给的应用组；没有逐个写明的返回 None。"""
        v = self.entitlements.get(GROUPS, [])
        return v if isinstance(v, list) and all(isinstance(g, str) for g in v) else None

    def signs_sidestore(self):
        """SideStore 把数据放在它自己的应用组里，没有就启动不了；应用拿
        到的是描述文件里原样的应用组。"""
        groups = self.groups()
        return groups is None or any(SIDESTORE_GROUP in g or "*" in g for g in groups)

    def identifier(self, original):
        """这个包名的应用签成什么：它自己的；但在 `com.example.*` 之外
        的应用整个挂到它下面。明确写死的 App ID 也保留它自己的包名，
        用描述文件的 application-identifier 原样签名，Feather 和 ESign
        都是这样：一张只给一个 App ID 的证书也能并排装任意多个应用。"""
        under = self.pattern[:-1] if self.wildcard else ""
        return under + original if under and not (original.startswith(under) and original != under) else original

    def keeps_keychains_apart(self):
        """它允不允许 LiveContainer 的钥匙串组，一个应用一个。"""
        return "%s.*" % self.prefix in _strings(self.entitlements.get("keychain-access-groups"))


def inspect(archive, passwords, profile):
    """.p12 `archive` 里的 Pair，用 `passwords` 里第一个能打开它的密码，
    配 `profile`；不能签名的，CertificateError 说明原因。"""
    for password in dict.fromkeys(passwords):
        try:
            cert, key, others = p12.open_all(archive, password)
            break
        except p12.WrongPassword:
            continue
        except p12.P12Error as e:
            raise CertificateError("这不是 .p12 证书。" if str(e) == p12.NOT_P12 else str(e))
    else:
        raise WrongPassword()
    pair = Pair(cert, key, others, profile)
    problem = pair.problem(install.now())
    if problem:
        raise CertificateError(problem)
    return pair


# ------------------------------------------------------- 选了哪些文件

def from_zip(data):
    """卖家发的 zip 里的（.p12，描述文件，要试的密码），说明文件里写着
    密码的也带上。"""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            usable = [i for i in z.infolist() if not i.filename.startswith("__MACOSX/") and 0 < i.file_size <= MOST
                      and not i.filename.rsplit("/", 1)[-1].startswith(".")]

            def first(*ends):
                found = next((i for i in usable if i.filename.lower().endswith(ends)), None)
                return z.read(found) if found else None
            archive, profile, readme = first(".p12", ".pfx"), first(".mobileprovision"), first(".txt")
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError):
        raise CertificateError(NOT_A_PAIR)
    if not archive or not profile:
        raise CertificateError(NOT_A_PAIR)
    named = password_in(readme.decode("utf-8", "replace")) if readme else None
    return archive, profile, [named] if named else []


def password_in(readme):
    """说明文件里写的密码：「Password is x」「Password: x」
    「p12 password = x」「密码：x」「密码是 x」。"""
    for text in readme.splitlines():
        m = re.match(r"\s*(?:p12\s+|certificate\s+)?password\s*(?:is\b\s*:?|:|=)\s*(.+?)\s*$", text, re.I) or \
            re.match(r"\s*(?:p12\s*)?密码\s*(?:是\s*[:：]?|[:：=])\s*(.+?)\s*$", text)
        if m:
            quoted = re.match(r"[\"'`“](.+)[\"'`”]$", m[1])
            return quoted[1] if quoted else m[1]
    return None


def sort_files(files):
    """选的文件里的（.p12，描述文件，密码），`files` 是 [(名字, 字节)]：
    zip 一次给齐；描述文件按名字认，或按它明文带着的 plist 认（.p12
    从不带）。还没选的返回 None。"""
    archive = profile = None
    passwords = []
    for name, data in files:
        if name.lower().endswith(".zip"):
            archive, profile, passwords = from_zip(data)
        elif name.lower().endswith((".mobileprovision", ".provisionprofile")) or (
                not name.lower().endswith((".p12", ".pfx")) and b"<plist" in data):
            profile = data
        else:
            archive = data
    return archive, profile, passwords


# ------------------------------------------------------------ 留着它们

_read = {}      # id -> （它的文件时间，Pair）：页面每秒都问一遍


def _path(id):
    return state.path(os.path.join(FOLDER, id + ".json"))


def keep(pair):
    """留下这一对，从现在起用它签名。"""
    b64 = lambda data: base64.b64encode(data).decode()
    state.write_private(_path(pair.id), json.dumps({
        "certificate": b64(pair.cert), "key": b64(crypto.rsa_to_der(pair.key)), "others": [b64(c) for c in pair.others],
        "profile": b64(pair.der)}))
    choose(pair.id)
    log("证书：已导入 %s，团队 %s，描述文件“%s”（%s，App ID %s.%s，%s），有效期至 %s" % (
        pair.name, pair.team, pair.profile_name, pair.kind, pair.prefix, pair.pattern,
        "任何设备" if pair.all_devices else "%d 台设备" % len(pair.devices), install.date(pair.expires)))


def load(id):
    """存为 `id` 的 Pair；不在了或读不了，抛 CertificateError。"""
    try:
        at = os.stat(_path(id)).st_mtime_ns
        if _read.get(id, (None, None))[0] == at:
            return _read[id][1]
        with open(_path(id), "rb") as f:
            kept = json.load(f)
        raw = lambda k: base64.b64decode(kept[k])
        pair = Pair(raw("certificate"), crypto.rsa_from_der(raw("key")), [base64.b64decode(c) for c in kept["others"]],
                    raw("profile"))
    except FileNotFoundError:
        raise CertificateError("签名它的那张证书已经不在了。请在「工具 › 证书」里重新导入。")
    except (OSError, ValueError, KeyError, TypeError, CertificateError) as e:
        log("证书：%s 读不了：%r" % (id, e))
        raise CertificateError("一张导入的证书读不了了。请在「工具 › 证书」里重新导入。")
    _read[id] = at, pair
    return pair


def ids():
    """留着的那些，最新的在前。"""
    folder = state.path(FOLDER)
    try:
        names = [n for n in os.listdir(folder) if re.fullmatch(r"[0-9a-f]{16}\.json", n)]
        return [n[:-5] for n in sorted(names, key=lambda n: -os.stat(os.path.join(folder, n)).st_mtime)]
    except OSError:
        return []


def listed(udid):
    """留着的那些，给页面看。`here`：这台设备（`udid`）在不在它的设备
    名单里；还不知道时为 None。"""
    out = []
    for id in ids():
        try:
            pair = load(id)
        except CertificateError:
            out.append({"id": id, "name": "读不了的证书", "broken": True})
            continue
        out.append({"id": id, "name": pair.profile_name or pair.name, "kind": KINDS[pair.kind], "expires": pair.expires,
                    "team": "%s (%s)" % (pair.team_name, pair.team) if pair.team_name else pair.team,
                    "here": True if pair.all_devices else pair.covers(udid) if udid else None})
    return out


def chosen():
    """安装时用哪张签名的 id；空字符串表示用 Apple ID。"""
    id = state.settings()["signing_certificate"]
    return id if id and os.path.exists(_path(id)) else ""


def choose(id):
    if id and id not in ids():
        raise CertificateError("那张证书已经不在了。")
    state.save_settings({"signing_certificate": id})
    log("证书：安装改用%s签名" % ("导入的证书 %s" % id if id else "Apple ID"))


def remove(id):
    if id in ids():
        os.remove(_path(id))
        _read.pop(id, None)
        log("证书：已删除 %s" % id)
    if state.settings()["signing_certificate"] == id:
        choose("")


def usable(id, udid):
    """存为 `id` 的 Pair，用来给这台设备签名（`udid`，还不知道时为空）；
    不能再签的抛 CertificateError。"""
    pair = load(id)
    name = pair.profile_name or pair.name
    if pair.expires <= install.now():
        raise CertificateError("“%s”已经到期了。请在「工具 › 证书」里导入新的证书和描述文件，"
                               "或者在那里改选 Apple ID。" % name)
    if udid and not pair.covers(udid):
        raise CertificateError("你的描述文件“%s”里没有列出%s（%s）。请在开发者账号里把这台设备加进去，"
                               "重新下载描述文件，再到「工具 › 证书」里导入。"
                               % (name, devicekind.this(), udid))
    return pair


def in_use(udid):
    """安装时签名的那张（`usable`）；用 Apple ID 时返回 None。"""
    id = chosen()
    return usable(id, udid) if id else None
