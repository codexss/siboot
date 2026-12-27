"""自定义应用：签名之前用户改应用的什么（SideInstaller 2.6.0 的
`IPACustomization`，照 Feather 的）：名字、图标、包名和版本，去掉的
framework、扩展和库，用户自己的权限文件，和免费签名带得动的 Info.plist
开关。注入不搬。

选择按应用自己存，按它原来的包名（或它是 SideInstaller 的哪一款），新版
的它也照样签。装的时候用的那份再按装成的包名存一份：续签重新签名时
还是同一个应用，不管之后在页面上改了什么。"""

import base64
import json
import os
import plistlib
import re

from . import catalog, state
from .sign import bundle, codesign, macho

# 每项选择和没改时是什么。`version_of`：设 `version` 时 IPA 的版本，
# 新版应用用它自己的、不穿旧的。`removed`：应用里的路径
# ("Frameworks/Foo.framework")；`removed_dylibs`：它的可执行文件不再
# 加载的。`entitlements`：选的文件名。
FIELDS = {"name": "", "bundle_id": "", "version": "", "version_of": "", "icon": False, "removed": [],
          "removed_dylibs": [], "appearance": "", "minimum_os": "", "files_access": False, "document_browser": False,
          "promotion": False, "game_mode": False, "full_screen": False, "no_url_schemes": False,
          "rename_translations": True, "liquid_glass": "", "entitlements": ""}
# The ones that say how others are done, and change nothing themselves.
HOW = ("version_of", "rename_translations")
VALUES = {"appearance": ("", "Light", "Dark"), "liquid_glass": ("", "off", "on"),
          "minimum_os": ("", "18.0", "17.0", "16.0", "15.0", "14.0")}
# Info.plist keys a switch turns on, and what the log calls it.
SWITCHES = [("files_access", ("LSSupportsOpeningDocumentsInPlace", "UIFileSharingEnabled"), "在「文件」中显示"),
            ("document_browser", ("UISupportsDocumentBrowser",), "文档浏览器"),
            ("promotion", ("CADisableMinimumFrameDurationOnPhone",), "ProMotion"),
            ("game_mode", ("GCSupportsGameMode",), "游戏模式"),
            ("full_screen", ("UIRequiresFullScreen",), "iPad 全屏")]
# An icon's files, by the name iOS looks for and their side in pixels.
ICON = "SibootIcon"
ICONS = [("60x60@2x.png", 120), ("60x60@3x.png", 180), ("76x76@2x~ipad.png", 152), ("83.5x83.5@2x~ipad.png", 167)]
# The profile alone decides these: an app signed with another App ID or team than its profile names doesn't install.
PROFILE_ONLY = ("application-identifier", "com.apple.developer.team-identifier")
NAME_KEYS = ("CFBundleDisplayName", "CFBundleName")
PNG = b"\x89PNG\r\n\x1a\n"


class CustomizeError(bundle.BundleError):
    pass


def is_bundle_id(text):
    """Letters, digits, hyphens and dots, as Apple allows in one."""
    return bool(re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*", text))


def clean(raw):
    """Choices with every field there, and none but what it may hold."""
    out = {k: list(v) if isinstance(v, list) else v for k, v in FIELDS.items()}
    for k, v in (raw if isinstance(raw, dict) else {}).items():
        if k not in FIELDS or type(v) is not type(FIELDS[k]) or v not in VALUES.get(k, (v,)):
            continue
        out[k] = list(dict.fromkeys(x for x in v if isinstance(x, str))) if isinstance(v, list) else \
            v.strip() if isinstance(v, str) else v
    if out["bundle_id"] and not is_bundle_id(out["bundle_id"]):
        out["bundle_id"] = ""
    return out


def plain(choices):
    """Whether an app signed with these comes out as it is."""
    return all(choices[k] == v for k, v in FIELDS.items() if k not in HOW)


def resolved(choices, name, bundle_id, version):
    """The choices for an app of this name, identifier and version: what only
    repeats its own is dropped, and so is a version set for another one."""
    out = dict(choices)
    if out["name"] == name:
        out["name"] = ""
    if out["bundle_id"] == bundle_id:
        out["bundle_id"] = ""
    if out["version"] == version or out["version_of"] != version:
        out["version"] = ""
    return out


def in_words(choices):
    """What the choices change, in a few words for the Install tab."""
    left_out = len(choices["removed"]) + len(choices["removed_dylibs"])
    words = [w for w, on in (("名称", choices["name"]), ("包名", choices["bundle_id"]),
                             ("版本", choices["version"]), ("图标", choices["icon"]),
                             ("去掉 %d 项" % left_out, left_out), ("权限文件", choices["entitlements"])) if on]
    switched = sum(1 for k in ("appearance", "minimum_os", "no_url_schemes", "liquid_glass") if choices[k]) + \
        sum(1 for k, _, _ in SWITCHES if choices[k])
    return "、".join(words + (["%d 项设置" % switched] if switched else []))


def _safe(text):
    return re.sub(r"[^A-Za-z0-9.-]", "_", text) or "app"


def _file_name(name):
    """A picked file's name, as one siboot can keep it under."""
    return re.sub(r"[\0-\x1f/\\]", "_", os.path.basename(name)).lstrip(".")[-120:] or "file"


class Kept:
    """一个应用的选择：一个文件夹，里面是 `choices.json` 和为它们选的
    东西：各个尺寸的图标、权限文件。"""

    def __init__(self, name):
        self.folder = state.path(os.path.join("customize", name))

    def path(self, *names):
        return os.path.join(self.folder, *names)

    def choices(self):
        try:
            with open(self.path("choices.json"), "rb") as f:
                return clean(json.load(f))
        except (OSError, ValueError):
            return clean({})

    def save(self, choices):
        """Keeps the choices, and forgets the app once they change nothing."""
        choices = clean(choices)
        if plain(choices) and all(choices[k] == FIELDS[k] for k in HOW if k != "version_of"):
            return self.forget()
        state.write_private(self.path("choices.json"), json.dumps(choices, indent=2))

    def change(self, patch):
        self.save(dict(self.choices(), **patch))

    def forget(self):
        state.remove_tree(self.folder)

    def _read(self, *names):
        try:
            with open(self.path(*names), "rb") as f:
                return f.read()
        except OSError:
            return None

    def icon(self, side=180):
        return self._read("icon-%d.png" % side) if self.choices()["icon"] else None

    def set_icon(self, pictures):
        """`pictures`: a PNG by its side in pixels, one for each of ICONS;
        {} for the app's own again."""
        for _, side in ICONS if pictures else ():
            data = pictures.get(side) or b""
            if data[:8] != PNG or data[16:24] != side.to_bytes(4, "big") * 2:
                raise CustomizeError("这张图片做不成图标。")
        for _, side in ICONS:
            if pictures:
                state.write_private(self.path("icon-%d.png" % side), pictures[side])
            elif os.path.isfile(self.path("icon-%d.png" % side)):
                os.remove(self.path("icon-%d.png" % side))
        self.change({"icon": bool(pictures)})

    def entitlements(self):
        return _entitlements(self._read("entitlements.plist") or b"") if self.choices()["entitlements"] else None

    def set_entitlements(self, name, data):
        """A file of entitlements, or the profile's alone again with no name."""
        if name:
            if _entitlements(data) is None:
                raise CustomizeError("%s 不是权限列表。" % name)
            state.write_private(self.path("entitlements.plist"), data)
        elif os.path.isfile(self.path("entitlements.plist")):
            os.remove(self.path("entitlements.plist"))
        self.change({"entitlements": name})

    def copy_to(self, other):
        """The same choices for `other`, in place of its own."""
        other.forget()
        choices = self.choices()
        if plain(choices):
            return
        files = ["entitlements.plist"] + ["icon-%d.png" % side for _, side in ICONS]
        for names in [(n,) for n in files]:
            data = self._read(*names)
            if data is not None:
                state.write_private(other.path(*names), data)
        state.write_private(other.path("choices.json"), json.dumps(choices, indent=2))


def of_app(bundle_id, build=None):
    """The choices for an app by its own identifier; one of SideInstaller's
    builds has its own, whichever channel or file it comes from."""
    return Kept("build-" + build if build else "app-" + _safe(bundle_id))


def of_installed(bundle_id):
    """What the app installed as `bundle_id` was signed with."""
    return Kept("installed-" + _safe(bundle_id))


def _entitlements(data):
    try:
        found = plistlib.loads(data)
    except Exception:
        return None
    return found if isinstance(found, dict) and found else None


def told(value):
    """An entitlement's value, for the page."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        if value and all(isinstance(v, str) for v in value):
            return ", ".join(value)
        return "%d 项" % len(value)
    if isinstance(value, dict):
        return "%d 个键" % len(value)
    return "%d 字节" % len(value) if isinstance(value, bytes) else str(value)


# ------------------------------------------------------- What an IPA holds

def _picture(z, files, base, loose=False):
    """The biggest PNG of an icon's name: "AppIcon60x60" is there as
    AppIcon60x60@2x.png, @3x, ~ipad… `loose`: any that starts with it, for an
    asset catalog's name."""
    stem = base[:-4] if base.lower().endswith(".png") else base
    if not stem:
        return ""
    fits = [i for path, i in files.items() if "/" not in path and path.startswith(stem) and
            path.lower().endswith(".png") and (loose or path[len(stem)] in "@~.") and i.file_size < 2 << 20]
    for info in sorted(fits, key=lambda i: -i.file_size):
        data = z.read(info)
        if data.startswith(PNG):
            return "data:image/png;base64," + base64.b64encode(data).decode()
    return ""


def contents(path):
    """What the Customize page shows of the IPA at `path`, read without
    unpacking it: the app's own values, its icon and the other icons it has
    as PNGs, what's in Frameworks/, PlugIns/ and Extensions/, and the
    libraries its executable loads from inside the app."""
    peek = bundle.peek(path)
    with bundle.archive(path) as z:
        names = z.namelist()
        plist_name = bundle.main_info_name(names)
        root = plist_name[:-len("Info.plist")]
        info = plistlib.loads(z.read(plist_name))
        files = {i.filename[len(root):]: i for i in z.infolist() if i.filename.startswith(root) and not i.is_dir()}
        a_dict = lambda v: v if isinstance(v, dict) else {}
        a_list = lambda v: [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
        icons = a_dict(info.get("CFBundleIcons"))
        primary = a_dict(icons.get("CFBundlePrimaryIcon"))
        own = [n for n in a_list(primary.get("CFBundleIconFiles"))[::-1] + a_list(info.get("CFBundleIconFiles")) +
               [info.get("CFBundleIconFile")] if isinstance(n, str)]
        listed = [n for n in (primary.get("CFBundleIconName"), "AppIcon") if isinstance(n, str)]
        first = lambda found: next((p for p in found if p), "")
        icon = first(_picture(z, files, n) for n in own) or first(_picture(z, files, n, True) for n in listed)
        others = []
        for name, value in sorted(a_dict(icons.get("CFBundleAlternateIcons")).items())[:60]:
            shown = first(_picture(z, files, n) for n in a_list(a_dict(value).get("CFBundleIconFiles"))[::-1])
            if shown:
                others.append({"name": name, "icon": shown})

        def items(folder, only=""):
            sizes = {}
            for p, i in files.items():
                top = p[len(folder) + 1:].split("/")[0] if p.startswith(folder + "/") else ""
                if top.endswith(only) and top:
                    sizes[top] = sizes.get(top, 0) + i.file_size
            return [{"path": "%s/%s" % (folder, n), "size": sizes[n]} for n in sorted(sizes, key=str.lower)]

        loads = []
        executable = info.get("CFBundleExecutable")
        if isinstance(executable, str) and executable in files:
            with z.open(files[executable]) as f:
                loads = macho.dylibs(codesign.first_head(f, files[executable].file_size)[0])
    return {"name": peek.name, "bundle_id": peek.id, "version": peek.version, "minimum_os": peek.minimum_os,
            "icon": icon, "icons": others, "frameworks": items("Frameworks"),
            "plugins": items("PlugIns") + items("Extensions", ".appex"),
            "dylibs": [p for p in loads if not p.startswith("/")],
            "system": sum(1 for p in loads if p.startswith("/")), "url_schemes": bool(info.get("CFBundleURLTypes"))}


# ------------------------------------------------------ Changing the app

def apply(ipa, kept):
    """Changes the app in `ipa` (a bundle.Ipa) as `kept` says, before it's
    signed: (what it changed, for the log; the entitlements to sign it with
    as well, or None). Nothing is asked of Apple before this has gone well."""
    main = ipa.main_app()
    c = resolved(kept.choices(), main.name, main.id, main.version)
    if plain(c):
        return [], None
    info, done = dict(main.info), []
    for path in c["removed"]:       # first, so nothing below changes what goes
        if ".." not in path.split("/") and path.strip("/") and ipa.remove(main.dir + "/" + path.strip("/")):
            done.append("去掉 %s" % path)
    if c["bundle_id"]:
        moved = _move_identifiers(ipa, main, c["bundle_id"])
        info["CFBundleIdentifier"] = c["bundle_id"]
        done.append("包名 %s → %s%s" % (main.id, c["bundle_id"], "（和 %d 个扩展）" % moved if moved else ""))
    if c["name"]:
        info.update({k: c["name"] for k in NAME_KEYS})
        done.append("名称 → %s" % c["name"])
        renamed = _rename_translations(ipa, main.dir, c["name"]) if c["rename_translations"] else 0
        if renamed:
            done.append("名称写进 %d 份翻译" % renamed)
    if c["version"]:
        info["CFBundleShortVersionString"] = info["CFBundleVersion"] = c["version"]
        done.append("版本 → %s" % c["version"])
    if c["icon"]:
        _new_icon(ipa, main.dir, info, kept)
        done.append("新图标")
    if c["appearance"]:
        info["UIUserInterfaceStyle"] = c["appearance"]
        done.append("外观 → %s" % c["appearance"])
    if c["minimum_os"]:
        info["MinimumOSVersion"] = c["minimum_os"]
        done.append("最低 iOS → %s" % c["minimum_os"])
    for key, names, what in SWITCHES:
        if c[key]:
            info.update({n: True for n in names})
            done.append(what)
    if c["no_url_schemes"] and info.pop("CFBundleURLTypes", None) is not None:
        done.append("去掉 URL 方案")
    # A list of devices keeps the app off any iPhone it doesn't name; Feather drops it every time.
    if info.pop("UISupportedDevices", None) is not None:
        done.append("去掉设备列表")
    executable = main.dir + "/" + main.executable
    glass = c["liquid_glass"]
    if c["removed_dylibs"] or glass == "on":
        loaded = set(macho.dylibs(codesign.first_slice(ipa.files[executable].data)))
        ipa.change_binary(executable, remove=c["removed_dylibs"], sdk=26 if glass == "on" else None)
        done += ["不再加载 %s" % p for p in c["removed_dylibs"] if p in loaded]
    if glass:
        info["UIDesignRequiresCompatibility"] = glass == "off"
        done.append("Liquid Glass %s" % glass)
    ipa.write_info(main.dir, info)
    extra = kept.entitlements()
    if extra:
        done.append("%s 里的权限" % c["entitlements"])
    return done, extra


def _move_identifiers(ipa, main, new):
    """Moves every app and extension inside the app from under its old
    identifier to `new`, with the keys that name the app they belong to; how
    many moved."""
    old, count = main.id, 0

    def moved(v):
        return new + v[len(old):] if isinstance(v, str) and (v == old or v.startswith(old + ".")) else v

    for b in ipa.bundles():
        if b.dir == main.dir or b.kind == bundle.FRAMEWORK:
            continue
        info = dict(b.info)
        for key in ("CFBundleIdentifier", "WKCompanionAppBundleIdentifier"):
            if key in info:
                info[key] = moved(info[key])
        extension = info.get("NSExtension")
        if isinstance(extension, dict):
            extension = info["NSExtension"] = dict(extension)
            attributes = extension.get("NSExtensionAttributes")
            if isinstance(attributes, dict) and "WKAppBundleIdentifier" in attributes:
                extension["NSExtensionAttributes"] = dict(
                    attributes, WKAppBundleIdentifier=moved(attributes["WKAppBundleIdentifier"]))
            group = extension.get("NSExtensionFileProviderDocumentGroup")
            if isinstance(group, str):
                extension["NSExtensionFileProviderDocumentGroup"] = group.replace(old, new)
        if info != b.info:
            count += info.get("CFBundleIdentifier") != b.id
            ipa.write_info(b.dir, info)
    return count


# A name's line in a .strings file that's text: `"CFBundleDisplayName" = "Maps";`
_NAME_LINE = re.compile(r'("?)(%s)\1(\s*=\s*)("(?:[^"\\]|\\.)*"|[\w./-]+)' % "|".join(NAME_KEYS))


def _rename_strings(data, name):
    """An InfoPlist.strings with the app's name in it replaced, as the plist
    or the text it is; None when it names no app."""
    if data.startswith((b"bplist00", b"<?xml")):
        try:
            table = plistlib.loads(data)
        except Exception:
            return None
        keys = [k for k in NAME_KEYS if k in table] if isinstance(table, dict) else []
        table.update({k: name for k in keys}) if keys else None
        return plistlib.dumps(table, fmt=plistlib.FMT_BINARY) if keys else None
    encoding = next((e for mark, e in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig"))
                     if data.startswith(mark)), "utf-8")
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    quoted = '"%s"' % name.replace("\\", "\\\\").replace('"', '\\"')
    out, count = _NAME_LINE.subn(lambda m: m[1] + m[2] + m[1] + m[3] + quoted, text)
    return out.encode(encoding) if count else None


def _rename_translations(ipa, app, name):
    """Writes the name over the one in each translation, which the Home Screen
    shows ahead of the app's own; how many had one."""
    count = 0
    for path in [p for p in ipa.files if p.startswith(app + "/") and p.endswith(".lproj/InfoPlist.strings")
                 and p.count("/") == app.count("/") + 2]:
        new = _rename_strings(ipa.read(path), name)
        if new is not None:
            ipa.put(path, new, ipa.files[path].mode)
            count += 1
    # Newer builds can keep every language in one table.
    table = app + "/InfoPlist.loctable"
    if table in ipa.files:
        try:
            languages = plistlib.loads(ipa.read(table))
        except Exception:
            return count
        named = [v for v in languages.values() if isinstance(v, dict) and any(k in v for k in NAME_KEYS)]
        for strings in named:
            strings.update({k: name for k in NAME_KEYS if k in strings})
        if named:
            ipa.put(table, plistlib.dumps(languages, fmt=plistlib.FMT_BINARY), ipa.files[table].mode)
    else:
        named = []
    return count + len(named)


def _new_icon(ipa, app, info, kept):
    """The icon's files, and the keys that point at them. Its name matches
    nothing in the asset catalog, so iOS takes the files; the app's alternate
    icons stay."""
    for name, side in ICONS:
        data = kept.icon(side)
        if data is None:
            raise CustomizeError("为它选的图标不见了。请重新选。")
        ipa.put("%s/%s%s" % (app, ICON, name), data)
    phone, pad = [ICON + "60x60"], [ICON + "60x60", ICON + "76x76", ICON + "83.5x83.5"]
    for key, files in (("CFBundleIcons", phone), ("CFBundleIcons~ipad", pad)):
        icons = dict(info[key]) if isinstance(info.get(key), dict) else {}
        icons["CFBundlePrimaryIcon"] = {"CFBundleIconFiles": files, "CFBundleIconName": ICON}
        info[key] = icons


def merge_entitlements(base, extra, team):
    """`extra`'s entitlements over the profile's `base`, but for its App ID
    and team. A team in front of a value becomes this one: Xcode's
    $(AppIdentifierPrefix), or another team's, as in a file taken from someone
    else's app. One the profile doesn't grant stops the app installing, which
    is the user's to weigh."""
    def ours(v):
        if isinstance(v, str):
            for prefix in ("$(AppIdentifierPrefix)", "$(TeamIdentifierPrefix)"):
                v = v.replace(prefix, team + ".")
            return re.sub(r"^[A-Z0-9]{10}\.(?=.)", team + ".", v)
        if isinstance(v, list):
            return [ours(x) for x in v]
        return {k: ours(x) for k, x in v.items()} if isinstance(v, dict) else v

    return dict(base, **{k: ours(v) for k, v in extra.items() if k not in PROFILE_ONLY})


# ------------------------------------------------------ The Customize page

class Editor:
    """The Customize page's hand in an app.App. `key` says which app: "custom"
    (the IPA picked), or one of SideInstaller's builds, whose choices are kept
    apart from any other app's."""

    def __init__(self, app):
        self.app = app
        self.read = {}      # path -> (its size and time, contents)
        self.words = {}     # key -> (which app, what its choices change), for the page's state

    def kept(self, key):
        """The choices `key` is installed with."""
        if key != catalog.CUSTOM:
            return of_app("", key)
        custom = self.app.i["custom"]
        if custom is None:
            raise CustomizeError("请先选择一个 IPA。")
        return of_app(custom["bundle_id"], custom["recognized"])

    def changed(self):
        """{key: what its choices change, in words}, for the page's state."""
        out = {}
        for key in catalog.ALL:
            custom = self.app.i["custom"] if key == catalog.CUSTOM else None
            if key == catalog.CUSTOM and custom is None:
                continue
            its = custom and (custom["bundle_id"], custom["name"], custom["version"])
            if key not in self.words or self.words[key][0] != its:
                choices = self.kept(key).choices()
                if custom:
                    choices = resolved(choices, custom["name"], custom["bundle_id"], custom["version"])
                self.words[key] = its, in_words(choices)
            if self.words[key][1]:
                out[key] = self.words[key][1]
        return out

    def ipa(self, key):
        """The IPA `key` would be installed from, or else any copy of that
        build kept; None when there's none yet."""
        if key == catalog.CUSTOM:
            custom = self.app.i["custom"]
            return custom["path"] if custom and os.path.isfile(custom["path"]) else None
        c = self.app._choice()
        if c["build"] == key:
            path = catalog.kept_path(key, c["channel"], c["version"].version if c["version"] else None)
            if catalog.kept(path):
                return path
        return next((p for p, k in catalog.all_kept() if k["build"] == key), None)

    def contents(self, path):
        mark = os.stat(path).st_size, os.stat(path).st_mtime
        if self.read.get(path, (None,))[0] != mark:
            self.read = {path: (mark, contents(path))}
        return self.read[path][1]

    def open(self, key):
        """What the page shows: the app's own values and what's changed in it.
        With no IPA yet, only that (`missing`): siboot gets the build first
        (`fetch`)."""
        path = self.ipa(key)
        if path is None:
            return {"missing": True}
        return dict(self.now(key), contents=self.contents(path), file=os.path.basename(path),
                    icon_sides=[side for _, side in ICONS])

    def now(self, key):
        kept = self.kept(key)
        choices, icon = kept.choices(), kept.icon()
        return {"choices": choices,
                "icon": "data:image/png;base64," + base64.b64encode(icon).decode() if icon else "",
                "entitlements": [[k, told(v)] for k, v in sorted((kept.entitlements() or {}).items())]}

    def _change(self, key, change):
        """Not while an install reads them."""
        with self.app.lock:
            if self.app.i["run"]["running"]:
                raise CustomizeError("请等安装结束后再改。")
            change(self.kept(key))
            self.words.pop(key, None)
        return self.now(key)

    def set(self, key, patch):
        """Changes some of the choices. The version is remembered with the one
        it replaces."""
        patch = {k: v for k, v in patch.items() if k in FIELDS and k not in ("icon", "entitlements", "version_of")}
        if patch.get("bundle_id") and not is_bundle_id(str(patch["bundle_id"]).strip()):
            raise CustomizeError("包名只能有字母、数字、连字符和点。")
        path = self.ipa(key)
        if patch.get("version") and path:
            patch["version_of"] = self.contents(path)["version"]
        return self._change(key, lambda kept: kept.change(patch))

    def set_icon(self, key, pictures):
        """`pictures`: {side in pixels: a PNG in base64}, or none for the app's
        own icon."""
        try:
            data = {int(side): base64.b64decode(v, validate=True) for side, v in pictures.items()}
        except (ValueError, TypeError):
            raise CustomizeError("这张图片做不成图标。")
        return self._change(key, lambda kept: kept.set_icon(data))

    def set_entitlements(self, key, name, data):
        try:
            raw = base64.b64decode(data, validate=True)
        except (ValueError, TypeError):
            raise CustomizeError("文件没有完整收到。")
        return self._change(key, lambda kept: kept.set_entitlements(_file_name(name) if name else "", raw))

    def reset(self, key):
        return self._change(key, lambda kept: kept.forget())

    def fetch(self, key):
        """Gets the build to customize, as an install would."""
        c = self.app._choice()
        if key == catalog.CUSTOM or c["build"] != key:
            raise CustomizeError("请先在「安装」标签页选它。")
        self.app.get_build(key, c, self.app.this_ios()[0])
        return ""
