"""日志里抹掉发给别人看时不该带的东西（照 SideInstaller 的 LogRedactor，
按 siboot V 写的日志行）：链接的查询串和登录信息、Apple ID、UDID、
团队和证书里的姓名。排查要用的留着：主机和路径、版本、状态、报错、
团队 ID。

链接先抹：`pass@host` 会被当成邮箱，密码就留下一半。"""

import re


def mask_apple_id(text):
    """`a***z@example.com`，或手机号的最后两位。"""
    local, at, domain = text.strip().rpartition("@")
    if not at:
        digits = re.sub(r"\D", "", text)
        return "•••" + digits[-2:] if len(digits) > 2 else "•••"
    return "%s***%s@%s" % (local[:1], local[-1:] if len(local) > 2 else "", domain)


def mask_udid(udid):
    """留芯片前缀（`00008120-`）和最后四位：两份日志还能对上同一台设备。"""
    head, dash, tail = udid.partition("-")
    return "%s-…%s" % (head, tail[-4:]) if dash and len(head) == 8 else "…" + udid[-4:]


def _without_query(rest):
    """链接的查询串或片段换成标记。后面跟着的标点是句子的。"""
    carried = rest.rstrip(".,;:!?)]}…'>`")
    return carried[0] + "‹已抹掉›" + rest[len(carried):] if len(carried) > 1 else rest


def _link(m):
    return m[1] + m[3] + m[4] + _without_query(m[5] or "")


RULES = (
    # 链接：私密或签过名的链接秘密在查询串里，不管参数叫什么；服务器登录信息在主机前面。
    (re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^\s/?#\"<>]*@)?([^\s/?#@\"'<>]*)([^\s?#\"'<>]*)([?#][^\s\"]*)?"), _link),
    # 前面没有这种链接的查询串：没有协议头，或路径里有空格。
    (re.compile(r"(?<=[^\s?#\"])\?[^\s\"=&?#]{1,64}=[^\s\"]*"), lambda m: _without_query(m[0])),
    (re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b"), lambda m: mask_udid(m[0])),
    (re.compile(r"[A-Za-z0-9._%+*-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), lambda m: mask_apple_id(m[0])),
    # 个人团队和证书以主人名字命名。团队 ID 留着：包名里带着它。
    (re.compile(r"\b(team:? )[^\n]+ (\([A-Z0-9]{10}\))"), lambda m: m[1] + "‹姓名› " + m[2]),
    (re.compile(r"(团队[:：] ?)[^\n]+ (\([A-Z0-9]{10}\))"), lambda m: m[1] + "‹姓名› " + m[2]),
    (re.compile(r"\b((?:Apple|iPhone|Mac) (?:Develop\w+|Distribution): )[^\n(]+( \()"), lambda m: m[1] + "‹姓名›" + m[2]),
)


def redact(text):
    for pattern, put in RULES:
        text = pattern.sub(put, text)
    return text
