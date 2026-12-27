"""设置 › 开发者门户（只读版）：这个团队在 Apple 那里有什么——App ID、
描述文件、应用组、设备。证书不在这里读，「工具 › 证书」已经有那张列表。

只读是写死的：这里没有任何注册、改名、删除、分配的入口，`CHANGES`
是空的，`change()` 一律拒绝；向 Apple 发的也只有 list* 和下载已列出
的描述文件。按 App ID 取描述文件（downloadTeamProvisioningProfile）
不在只读之列——Apple 会在被问时新建或续期它，所以上游靠它读「这个
App ID 分到了哪些应用组」的那条路也没有搬。

读到的列表放在状态的 `portal` 里（App ID 例外，和「工具 › 权限」
共用 `app_ids`，多带 capabilities / grouped 两项）。某张列表被 Apple
拒绝时，拒绝的话记在 `refused` 里、其余照常显示；全被拒绝才整件事
报错（登录过期之类）。"""

import base64
import re

from .apple import portal
from .log import line as log

# The lists, in the order they're read, by what the status line calls them.
PARTS = {"app_ids": "App ID", "profiles": "描述文件", "groups": "应用组", "devices": "设备"}

# What the page can change: nothing. Kept, empty, so wiring copied from
# upstream (which dispatches CHANGES to change()) can never reach a write.
CHANGES = {}

# The state's `portal` before anything is read: a list is None until read.
NONE = {"profiles": None, "groups": None, "devices": None, "left": None, "refused": {}}


class Refused(ValueError):
    """What Apple needn't be asked: said by siboot itself."""


class Developer:
    def __init__(self, app):
        self.app = app

    # ------------------------------------------------------------ the lists

    def _signed_in(self):
        # The local session as it stands: the saved sign-in renewed or a
        # sign-in popup (App.apple), the saved team or asked once (App.team).
        apple = self.app.apple()
        return self.app.portal(apple), self.app.team(apple)

    def _keep(self, **parts):
        """Shows what was read, unless its task was cancelled (App._keep)."""
        with self.app.lock:
            merged = dict(NONE, refused={})
            merged.update(self.app.i.get("portal") or {})
            merged.update(parts)
            merged["refused"] = dict(merged["refused"])
            self.app._keep(portal=merged)

    def _listed(self, part, key, value):
        """One entry of a list the page shows."""
        with self.app.lock:
            entries = self.app.i.get("app_ids") if part == "app_ids" else (self.app.i.get("portal") or NONE)[part]
        found = next((e for e in entries or [] if isinstance(e, dict) and e.get(key) == value), None)
        if not value or found is None:
            raise Refused("它已不在列表里了，请重新加载。")
        return found

    def read(self, part, p, team):
        """One list from Apple."""
        if part not in PARTS:
            raise Refused("没有这个列表。")
        self.app.status("正在读取 App ID" if part == "app_ids" else "正在读取" + PARTS[part])
        if part == "app_ids":
            listed, left = p.app_ids_and_room(team.id)
            self.app._keep(app_ids=[{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires,
                                     "capabilities": portal.capabilities(a.features),
                                     "grouped": a.features.get(portal.APP_GROUPS) is True} for a in listed])
            self._keep(left=left if team.free else None)
        else:
            # profiles / groups / devices: the Portal method of that name.
            self._keep(**{part: getattr(p, part)(team.id)})

    def load(self):
        """All of them. A list Apple refuses this team is said in its place,
        with the others shown."""
        p, team = self._signed_in()
        refused, first = {}, None
        for part in PARTS:
            try:
                self.read(part, p, team)
            except portal.Lost:
                raise
            except portal.PortalError as e:
                log("portal: 读取%s被拒绝：%s" % (PARTS[part], e))
                refused[part], first = str(e), first or e
        if len(refused) == len(PARTS):
            raise first         # an expired session, say
        self._keep(refused=refused)
        return ""

    # ------------------------------------------------------------- profiles

    def profile(self, profile_id):
        """One of the listed profiles, as a file. Only one the list just
        showed: downloading it neither makes nor renews one at Apple."""
        p, team = self._signed_in()
        listed = self._listed("profiles", "id", profile_id)
        data = p.profile_by_id(team.id, profile_id)
        name = "%s.mobileprovision" % re.sub(r"[/\\:]", "-", listed["name"] or listed["identifier"] or "profile")
        return {"name": name, "data": base64.b64encode(data).decode(), "type": "application/octet-stream"}

    # ----------------------------------------------------------------- none

    def change(self, name, *args):
        """Upstream's writes, disabled: registering, renaming and deleting
        are not part of this page."""
        raise Refused("开发者门户在 siboot V 里只读：不能注册、改名或删除。")
