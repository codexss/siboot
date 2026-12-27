"""自定义应用：签名之前改加载命令、应用改成什么、选择存在哪。Mach-O 和
包都在这里造；同样的改动苹果自己的 dyld 在 Mac 上跑过。注入的用例
（.deb/zstd 解包、tweak 注入、加库和改指向）不搬，已删。"""

import base64
import os
import plistlib
import struct
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helpers import fat, identity, macho as plain_macho, make_ipa, rmtree, scratch  # noqa: E402

from siboot import app as app_mod, catalog, customize, install, state, web  # noqa: E402
from siboot.sign import bundle, codesign, macho  # noqa: E402

SYSTEM = "/usr/lib/libSystem.B.dylib"


def binary(loads=(SYSTEM,), rpaths=(), sdk=0x120000, cpu=macho.ARM64, sub=0, room=0x4000):
    """A thin arm64 Mach-O that loads `loads`, its first section at `room`."""
    m = bytearray(plain_macho(0x8000))
    extra = b"".join(macho._dylib(p) for p in loads) + b"".join(macho._named(macho.LC_RPATH, b"", p) for p in rpaths)
    extra += struct.pack("<IIIIII", macho.LC_BUILD_VERSION, 24, 2, 0x110000, sdk, 0)
    at = 32 + struct.unpack_from("<I", m, 20)[0]
    m[at:at + len(extra)] = extra
    m[at + len(extra):0x4000] = b"\0" * (0x4000 - at - len(extra))
    struct.pack_into("<II", m, 4, cpu, sub)
    struct.pack_into("<II", m, 16, 2 + len(loads) + len(rpaths) + 1, at - 32 + len(extra))
    struct.pack_into("<I", m, 104 + 48, room)
    return bytes(m)


def sdk_of(data):
    return next(struct.unpack_from("<I", c, 16)[0] >> 16 for cmd, c in macho.commands(data)
                if cmd == macho.LC_BUILD_VERSION)


def png(side):
    return customize.PNG + b"\0\0\0\rIHDR" + struct.pack(">II", side, side) + b"\x08\x06\0\0\0"


PICTURES = {str(side): base64.b64encode(png(side)).decode() for _, side in customize.ICONS}
APP = "Payload/A.app/"


def app_files(executable=None, info=None, more=()):
    """The files of an app with a framework, an extension and a translation."""
    base = {"CFBundleIdentifier": "com.a", "CFBundleExecutable": "A", "CFBundleName": "Ay",
            "CFBundleShortVersionString": "1.0", "MinimumOSVersion": "17.0"}
    return [(APP + "Info.plist", plistlib.dumps(dict(base, **(info or {}))), 0o644),
            (APP + "A", executable or binary(["@rpath/F.framework/F", "@rpath/Old.dylib", SYSTEM]), 0o755),
            (APP + "Frameworks/F.framework/Info.plist", plistlib.dumps({"CFBundleIdentifier": "f",
                                                                        "CFBundleExecutable": "F"}), 0o644),
            (APP + "Frameworks/F.framework/F", binary(), 0o755),
            (APP + "Frameworks/Old.dylib", binary(), 0o755),
            (APP + "PlugIns/E.appex/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.a.ext", "CFBundleExecutable": "E", "NSExtension": {
                    "NSExtensionFileProviderDocumentGroup": "group.com.a",
                    "NSExtensionAttributes": {"WKAppBundleIdentifier": "com.a.watch"}}}), 0o644),
            (APP + "PlugIns/E.appex/E", binary(), 0o755)] + list(more)


class LoadCommands(unittest.TestCase):
    def test_reads(self):
        m = binary(["@rpath/A.dylib", SYSTEM], ["@executable_path/Frameworks"])
        self.assertEqual(macho.dylibs(m), ["@rpath/A.dylib", SYSTEM])
        self.assertEqual(macho.rpaths(m), ["@executable_path/Frameworks"])
        for cut in (0, 8, 31, 200):
            self.assertEqual(macho.dylibs(m[:cut]), [])

    def test_takes_out_the_last(self):
        m = binary(["@rpath/A.dylib", "@rpath/T.dylib"], ["@executable_path/Frameworks"])
        out = macho.changed_file(m, remove=["@rpath/T.dylib"])
        self.assertEqual(macho.dylibs(out), ["@rpath/A.dylib"])
        self.assertEqual(macho.rpaths(out), ["@executable_path/Frameworks"])
        self.assertEqual(len(out), len(m))

    def test_one_from_the_middle_keeps_its_place(self):
        """Symbols are bound by a library's place in the load order. And dyld
        refuses a binary that names a library twice."""
        m = binary(["@rpath/One.dylib", "@rpath/A.dylib", "@rpath/Two.dylib", SYSTEM])
        out = macho.changed_file(m, remove=["@rpath/One.dylib", "@rpath/Two.dylib", "@rpath/NotThere.dylib"])
        self.assertEqual(macho.dylibs(out), ["/-", "@rpath/A.dylib", "/./-", SYSTEM])
        weak = [cmd for cmd, c in macho.commands(out) if cmd == macho.LC_LOAD_WEAK_DYLIB]
        self.assertEqual((len(weak), len(out)), (2, len(m)))
        again = macho.changed_file(out, remove=["@rpath/A.dylib"])
        self.assertEqual(macho.dylibs(again), ["/-", "/././-", "/./-", SYSTEM])

    def test_sdk_goes_up_only(self):
        self.assertEqual(sdk_of(macho.changed_file(binary(), sdk=26)), 26)
        self.assertEqual(sdk_of(macho.changed_file(binary(sdk=0x1B0000), sdk=26)), 27)

    def test_every_slice(self):
        m = binary(["@rpath/A.dylib", SYSTEM])
        out = macho.changed_file(fat(m), remove=["@rpath/A.dylib"])
        self.assertEqual(macho.dylibs(out[0x4000:]), ["/-", SYSTEM])
        self.assertEqual(len(out), len(fat(m)))


class Case(unittest.TestCase):
    """An App with an IPA of its own as Custom."""

    def setUp(self):
        rmtree(state.home())
        os.makedirs(catalog.downloads_dir())
        self.siboot = app_mod.App()
        self.editor = self.siboot.customizer

    def custom(self, files):
        part = os.path.join(catalog.downloads_dir(), app_mod.CUSTOM_PART)
        make_ipa(part, files)
        self.siboot.set_custom(part)
        return self.siboot.i["custom"]["path"]

    def act(self, action, **r):
        return web.action(self.siboot, dict(r, action=action, app=r.get("app", "custom")), None)



class Page(Case):
    def test_what_an_ipa_holds(self):
        icons = {"CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["I60x60"], "CFBundleIconName": "I"},
                                   "CFBundleAlternateIcons": {"Dark": {"CFBundleIconFiles": ["D"]},
                                                              "Gone": {"CFBundleIconFiles": ["G"]}}},
                 "CFBundleURLTypes": [{}]}
        self.custom(app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120), 0o644),
                                                (APP + "I60x60@3x.png", png(180) + b"bigger", 0o644),
                                                (APP + "D@3x.png", png(60), 0o644)]))
        c = self.act("customize")["contents"]
        shown = lambda data: "data:image/png;base64," + base64.b64encode(data).decode()
        self.assertEqual((c["name"], c["bundle_id"], c["version"], c["minimum_os"]), ("Ay", "com.a", "1.0", "17.0"))
        self.assertEqual((c["icon"], c["icons"]), (shown(png(180) + b"bigger"), [{"name": "Dark",
                                                                                 "icon": shown(png(60))}]))
        self.assertEqual([f["path"] for f in c["frameworks"]], ["Frameworks/F.framework", "Frameworks/Old.dylib"])
        self.assertEqual([f["path"] for f in c["plugins"]], ["PlugIns/E.appex"])
        self.assertEqual((c["dylibs"], c["system"], c["url_schemes"]),
                         (["@rpath/F.framework/F", "@rpath/Old.dylib"], 1, True))

    def test_choices_are_kept_for_the_app(self):
        """By its own identifier: a newer copy has them, but for the version
        set for the older one; another app doesn't."""
        self.custom(app_files())
        self.assertEqual(self.siboot.snapshot()["customized"], {})
        r = self.act("customize_set", choices={"name": "Bee", "version": "9", "removed": ["Frameworks/Old.dylib"],
                                               "nonsense": 1, "game_mode": "yes"})
        self.assertEqual((r["choices"]["name"], r["choices"]["version_of"], r["choices"]["game_mode"]),
                         ("Bee", "1.0", False))
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "名称、版本、去掉 1 项"})
        self.custom(app_files(info={"CFBundleShortVersionString": "2.0"}))
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "名称、去掉 1 项"})
        self.custom(app_files(info={"CFBundleIdentifier": "com.b"}))
        self.assertEqual(self.siboot.snapshot()["customized"], {})
        self.custom(app_files())
        r = self.act("customize_reset")
        self.assertEqual(r["choices"], customize.clean({}))
        self.assertEqual(os.listdir(state.path("customize")), [])

    def test_what_is_refused(self):
        self.custom(app_files())
        for r, why in ((self.act("customize_set", choices={"bundle_id": "com.a b"}), "包名只能"),
                       (self.act("customize_icon", pictures={"180": "bm90IGE="}), "做不成图标"),
                       (self.act("customize_entitlements", name="x.plist", data="bm90IGE="), "不是权限列表")):
            self.assertFalse(r["ok"])
            self.assertIn(why, r["message"])
        with self.siboot.lock:
            self.siboot.i["run"]["running"] = True
        self.assertIn("等安装结束", self.act("customize_set", choices={"name": "x"})["message"])

    def test_icon_and_entitlements(self):
        self.custom(app_files())
        self.assertTrue(self.act("customize_icon", pictures=PICTURES)["icon"].startswith("data:image/png"))
        extra = base64.b64encode(plistlib.dumps({"b": [1, 2], "a": True, "c": ["x", "y"]})).decode()
        r = self.act("customize_entitlements", name="Mine.entitlements", data=extra)
        self.assertEqual(r["entitlements"], [["a", "true"], ["b", "2 项"], ["c", "x, y"]])
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "图标、权限文件"})
        r = self.act("customize_icon", pictures={})
        self.assertEqual((r["icon"], r["choices"]["icon"]), ("", False))
        r = self.act("customize_entitlements", name="", data="")
        self.assertEqual((r["entitlements"], r["choices"]["entitlements"]), ([], ""))

    def test_a_build_has_its_own(self):
        """One of SideInstaller's builds is got first, and what's changed in it
        is for it alone, also when it comes as a file."""
        self.siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        self.assertEqual(self.act("customize", app="sidestore"), {"ok": True, "missing": True})
        path = catalog.kept_path(catalog.SIDESTORE, catalog.STABLE)
        store = app_files(info={"CFBundleIdentifier": "com.SideStore.SideStore"})
        make_ipa(path, store)
        catalog.keep_info(path, {"build": "sidestore", "size": os.path.getsize(path)})
        self.assertEqual(self.act("customize", app="sidestore")["contents"]["name"], "Ay")
        self.act("customize_set", app="sidestore", choices={"name": "Store"})
        self.assertEqual(self.siboot.snapshot()["customized"], {"sidestore": "名称"})
        self.custom(store)
        self.assertEqual(self.siboot.snapshot()["customized"], {"sidestore": "名称", "custom": "名称"})



class Signed(Case):
    """The whole way: changed, signed, and read back."""

    @classmethod
    def setUpClass(cls):
        cls.id, _, _ = identity()

    def sign(self, path, kept):
        ipa = bundle.Ipa(path)
        done, extra = customize.apply(ipa, kept)
        main = ipa.main_app()
        plan = bundle.Plan(self.id, {b.dir: bundle.Signing(b.id, b"p", {"application-identifier": b.id})
                                     for b in ipa.bundles() if b.kind != bundle.FRAMEWORK})
        out = os.path.join(state.home(), "out.ipa")
        ipa.write(bundle.sign(ipa, plan, out))
        with zipfile.ZipFile(out) as z:
            self.assertIsNone(z.testzip())
            return done, extra, main, {n: z.read(n) for n in z.namelist()}

    def test_everything_at_once(self):
        strings = '"CFBundleDisplayName" = "Ah";\nCFBundleName = Ah;\n"Other" = "x";\n'
        path = self.custom(app_files(info={"UISupportedDevices": ["iPhone1,1"], "CFBundleURLTypes": [{}],
                                           "CFBundleIcons": {"CFBundleAlternateIcons": {"D": {}}}}, more=[
            (APP + "it.lproj/InfoPlist.strings", strings.encode("utf-16"), 0o644),
            (APP + "fr.lproj/InfoPlist.strings", plistlib.dumps({"CFBundleName": "Eh"}, fmt=plistlib.FMT_BINARY), 0o644),
            (APP + "InfoPlist.loctable", plistlib.dumps({"de": {"CFBundleDisplayName": "Oh"}, "LocProvenance": {}}), 0o644),
            (APP + "sub/InfoPlist.strings", b'"CFBundleName" = "stays";', 0o644)]))
        self.act("customize_icon", pictures=PICTURES)
        self.act("customize_set", choices={
            "name": 'New "one"', "bundle_id": "net.b", "version": "9.9", "removed": ["Frameworks/Old.dylib", "../x"],
            "removed_dylibs": ["@rpath/Old.dylib"], "appearance": "Dark", "minimum_os": "15.0", "files_access": True,
            "document_browser": True, "promotion": True, "game_mode": True, "full_screen": True,
            "no_url_schemes": True, "liquid_glass": "on"})
        done, _, main, files = self.sign(path, self.editor.kept("custom"))
        self.assertEqual((main.name, main.id, main.version), ('New "one"', "net.b", "9.9"))
        info = plistlib.loads(files[APP + "Info.plist"])
        for key, value in {"CFBundleName": 'New "one"', "CFBundleVersion": "9.9", "UIUserInterfaceStyle": "Dark",
                           "MinimumOSVersion": "15.0", "UIFileSharingEnabled": True, "GCSupportsGameMode": True,
                           "LSSupportsOpeningDocumentsInPlace": True, "UISupportsDocumentBrowser": True,
                           "CADisableMinimumFrameDurationOnPhone": True, "UIRequiresFullScreen": True,
                           "UIDesignRequiresCompatibility": False}.items():
            self.assertEqual(info[key], value, key)
        self.assertNotIn("CFBundleURLTypes", info)
        self.assertNotIn("UISupportedDevices", info)
        self.assertEqual(info["CFBundleIcons"], {"CFBundleAlternateIcons": {"D": {}}, "CFBundlePrimaryIcon": {
            "CFBundleIconFiles": ["SibootIcon60x60"], "CFBundleIconName": "SibootIcon"}})
        self.assertEqual(files[APP + "SibootIcon60x60@3x.png"], png(180))
        extension = plistlib.loads(files[APP + "PlugIns/E.appex/Info.plist"])
        self.assertEqual((extension["CFBundleIdentifier"], extension["NSExtension"]), ("net.b.ext", {
            "NSExtensionFileProviderDocumentGroup": "group.net.b",
            "NSExtensionAttributes": {"WKAppBundleIdentifier": "net.b.watch"}}))
        self.assertEqual(files[APP + "it.lproj/InfoPlist.strings"].decode("utf-16"), strings.replace(
            '"Ah"', '"New \\"one\\""').replace("= Ah", '= "New \\"one\\""'))
        self.assertEqual(plistlib.loads(files[APP + "fr.lproj/InfoPlist.strings"]), {"CFBundleName": 'New "one"'})
        self.assertEqual(plistlib.loads(files[APP + "InfoPlist.loctable"])["de"], {"CFBundleDisplayName": 'New "one"'})
        self.assertEqual(files[APP + "sub/InfoPlist.strings"], b'"CFBundleName" = "stays";')
        self.assertNotIn(APP + "Frameworks/Old.dylib", files)
        self.assertEqual(macho.dylibs(files[APP + "A"]), ["@rpath/F.framework/F", "/-", SYSTEM])
        self.assertEqual(sdk_of(files[APP + "A"]), 26)
        self.assertEqual(macho.dylibs(files[APP + "PlugIns/E.appex/E"]), [SYSTEM])
        self.assertIn("名称写进 3 份翻译", done)
        # The code and what it loads are what was signed.
        thin = codesign.Thin(files[APP + "A"], len(files[APP + "A"]))
        self.assertEqual(sum(thin.signature[1:]), len(files[APP + "A"]))

    def test_an_app_with_nothing_changed_is_signed_as_it_is(self):
        path = self.custom(app_files(info={"UISupportedDevices": ["iPhone1,1"]}))
        self.act("customize_set", choices={"name": "Ay", "rename_translations": False})
        done, extra, main, files = self.sign(path, self.editor.kept("custom"))
        self.assertEqual((done, extra, main.name), ([], None, "Ay"))
        self.assertIn("UISupportedDevices", plistlib.loads(files[APP + "Info.plist"]))

    def test_a_refresh_signs_what_was_installed(self):
        """Whatever the page says since: the choices an app was installed with
        are kept by the identifier it has there."""
        self.custom(app_files())
        self.act("customize_set", choices={"name": "First"})
        self.editor.kept("custom").copy_to(customize.of_installed("com.a.TEAM"))
        self.act("customize_set", choices={"name": "Second"})
        kept = customize.of_installed("com.a.TEAM")
        self.assertEqual(kept.choices()["name"], "First")
        self.act("customize_reset")
        self.editor.kept("custom").copy_to(kept)
        self.assertFalse(os.path.exists(kept.folder))

    def test_with_an_imported_certificate(self):
        """自定义后走现有管线：owncert 通配描述文件签改过的包名，权限文件
        叠在描述文件的上面。"""
        from helpers import blob_at
        from test_owncert import pair
        path = self.custom(app_files())
        extra = base64.b64encode(plistlib.dumps(
            {"keychain-access-groups": ["ABCDE12345.shared"]})).decode()
        self.act("customize_entitlements", name="Mine.entitlements", data=extra)
        self.act("customize_set", choices={"name": "Bee", "bundle_id": "net.b", "version": "9"})
        ctx = install.Context(None, None, "UDID", "Test", None, lambda t: None, lambda t, p: None)
        prepared = install.sign(ctx, None, path, None, None, pair(), self.editor.kept("custom"))
        self.assertEqual((prepared.bundle_id, prepared.original_id, prepared.name,
                          prepared.version, prepared.shown_version), ("net.b", "com.a", "Bee", "1.0", "9"))
        with zipfile.ZipFile(prepared.ipa) as z:
            info = plistlib.loads(z.read(APP + "Info.plist"))
            rights = plistlib.loads(blob_at(z.read(APP + "A"), 5)[8:])
        self.assertEqual((info["CFBundleName"], info["CFBundleIdentifier"]), ("Bee", "net.b"))
        self.assertEqual(rights["application-identifier"], "PREFIX1234.net.b")
        self.assertEqual(rights["keychain-access-groups"], ["PREFIX1234.shared"])

    def test_entitlements_over_the_profiles(self):
        base = {"application-identifier": "TEAMID1234.com.a", "get-task-allow": True, "keychain-access-groups": ["x"]}
        extra = {"application-identifier": "ABCDE12345.com.b", "com.apple.developer.team-identifier": "ABCDE12345",
                 "keychain-access-groups": ["ABCDE12345.shared", "$(AppIdentifierPrefix)more"], "new": {"k": "ABCDE12345."}}
        self.assertEqual(customize.merge_entitlements(base, extra, "TEAMID1234"), {
            "application-identifier": "TEAMID1234.com.a", "get-task-allow": True, "new": {"k": "ABCDE12345."},
            "keychain-access-groups": ["TEAMID1234.shared", "TEAMID1234.more"]})


if __name__ == "__main__":
    unittest.main()
