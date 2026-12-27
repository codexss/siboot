"""siboot V 保存的多个 Apple ID（SideInstaller 的 AccountStore）：每次登录留下的
东西，绝不存密码。

第一个账号的文件就在 siboot V 自己的文件夹里，和只有一个账号时一样。其余
每个账号有自己的文件夹，起步时复制一份现有的签名密钥和 anisette 身份，这样
之前用这把密钥做的证书还能找到。之后各管各的：某个 Apple ID 接管了另一张
证书、或某个身份被 Apple 拒绝，都不影响其他账号——它们的令牌属于做出来时
的那个身份。

其中一个是当前账号：安装和工具用它登录。续签用签了那个应用的团队所属的
账号。"""

import hashlib
import os

from .. import state
from .gsa import Account

SIGN_IN = ("account.plist", "team", "anisette-server")


def saved():
    """保存的全部 Apple ID，siboot V 自己文件夹里的那个排第一。"""
    try:
        folders = sorted(os.listdir(state.path("accounts")))
    except OSError:
        folders = []
    return [a for a in map(Account.load, [""] + [os.path.join("accounts", f) for f in folders]) if a]


def find(email):
    email = email.strip().lower()
    return next((a for a in saved() if a.email.lower() == email), None)


def in_use():
    """安装时登录用的 Apple ID：选中的那个，没有就第一个。"""
    return find(state.settings()["apple_id"]) or next(iter(saved()), None)


def use(email):
    state.save_settings({"apple_id": email})


def home_for(email):
    """`email` 登录后存放在哪个文件夹，没有就建。"""
    known = find(email)
    if known is not None:
        return known.home
    home = os.path.join("accounts", hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16])
    if os.path.isdir(state.path(home)):
        return home             # 之前退出过：它的密钥和身份还在
    if Account.load() is None:
        return ""
    for name in os.listdir(state.home()):
        if name in ("signing-key.der", "anisette-server") or (name.startswith("anisette-") and name.endswith(".plist")):
            with open(state.path(name), "rb") as f:
                state.write_private(state.path(os.path.join(home, name)), f.read())
    return home


def forget(home):
    """把 `home` 里的 Apple ID 退出登录。密钥和身份留着：再登录时接着用它
    已有的证书。"""
    account = Account.load(home)
    for name in SIGN_IN:
        try:
            os.remove(state.path(os.path.join(home, name)))
        except OSError:
            pass
    if account is not None and state.settings()["apple_id"] == account.email:
        use("")
