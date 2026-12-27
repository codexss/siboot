"""Mach-O 加载了什么，签名之前读和改（SideInstaller 的 `MachOEditor`，只搬
自定义应用用得上的部分）：它不再加载的库、它说自己是用哪个 SDK 构建的。
往里加库（注入）不搬。

加载命令在文件头和第一个段的数据之间，只指向别处的偏移、互不指向：原地
重写，长进链接器在它们后面留的填充里。所以大二进制也只需要开头一段在
内存里（`codesign.read_head`），签名时用改过的开头代替压缩包里的
（`bundle.Entry.edited`）。"""

import struct

from . import codesign

LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB = 0xC, 0x80000018, 0x8000001F
LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB = 0x20, 0x80000023
LOADS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB)
LC_RPATH = 0x8000001C
LC_BUILD_VERSION, LC_VERSION_MIN_IPHONEOS = 0x32, 0x25

ARM64, ARM64E = 0x0100000C, 2
FAT, FAT_64 = b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"

NOWHERE = "/-"      # 只占位置的库指向这里：那里什么都没有


class NoRoom(codesign.SignError):
    """加载命令在第一个段之前放不下了。"""


def commands(head):
    """thin 64 位 Mach-O 的 [(命令号, 它的字节)]，从它的开头读；不是这种
    Mach-O、或加载命令没读全时是 []。"""
    if head[:4] != codesign.THIN or len(head) < 32:
        return []
    count, size = struct.unpack_from("<II", head, 16)
    out, at, end = [], 32, 32 + size
    if end > len(head):
        return []
    for _ in range(count):
        if at + 8 > end:
            return []
        cmd, length = struct.unpack_from("<II", head, at)
        if length < 8 or at + length > end:
            return []
        out.append((cmd, bytes(head[at:at + length])))
        at += length
    return out


def _text(command):
    """一条库或运行路径命令在它给的偏移处写的路径。"""
    if len(command) < 12:
        return None
    at = struct.unpack_from("<I", command, 8)[0]
    if not 12 <= at < len(command):
        return None
    try:
        return command[at:].split(b"\0", 1)[0].decode("utf-8")
    except UnicodeDecodeError:
        return None


def dylibs(head):
    """它加载的库，按加载顺序。"""
    return [p for p in (_text(c) for cmd, c in commands(head) if cmd in LOADS) if p is not None]


def rpaths(head):
    return [p for p in (_text(c) for cmd, c in commands(head) if cmd == LC_RPATH) if p is not None]


def _named(cmd, middle, path):
    """一条加载命令：命令号和大小、`middle`、然后 `path` 补齐到 8 的倍数。"""
    name = path.encode() + b"\0"
    at = 12 + len(middle)
    size = (at + len(name) + 7) & ~7
    return struct.pack("<III", cmd, size, at) + middle + name + b"\0" * (size - at - len(name))


def _dylib(path, cmd=LC_LOAD_DYLIB, versions=struct.pack("<III", 2, 0x10000, 0x10000)):
    """`versions`：它的时间戳、当前版本和兼容版本。"""
    return _named(cmd, versions, path)


def changed(head, length, name="它", remove=(), sdk=None):
    """`length` 字节的 Mach-O 的开头 `head`，加载命令改过：字节数不变，
    没改动时就是原来的字节。

    `remove`：它不再加载的库。符号按库在加载顺序里的位置绑，拿掉一个
    后面还有库的，会让后面的绑到错的库上：所以末尾的直接拿掉，中间的
    原地变成弱加载一个不存在的路径，dyld 会跳过它。`sdk`：比它低时
    抬到这个数。

    dyld 不接受一个二进制里同一个库写两次（「duplicate linked dylib」，
    用新 SDK 构建的会这样），所以两个会变成同一个路径时，第二个换个
    写法：`/./-`。"""
    mach = codesign.Thin(head, length)
    listed = commands(head)
    remove = set(remove)
    loads = [i for i, (cmd, _) in enumerate(listed) if cmd in LOADS]
    gone = set()
    for i in reversed(loads):
        if _text(listed[i][1]) not in remove:
            break
        gone.add(i)
    paths = {i: _text(listed[i][1]) for i in loads if i not in gone}
    after = {i: NOWHERE if path in remove else path for i, path in paths.items() if path is not None}
    taken = {path for i, path in paths.items() if after.get(i) == path}
    out = []
    for i, (cmd, c) in enumerate(listed):
        if i in gone:
            continue
        if i in after and after[i] != paths[i]:
            path = after[i]
            while path in taken:
                path = path.replace("/", "/./", 1)
            taken.add(path)
            c = _dylib(path, LC_LOAD_WEAK_DYLIB)
        elif sdk and cmd in (LC_BUILD_VERSION, LC_VERSION_MIN_IPHONEOS):
            at = 16 if cmd == LC_BUILD_VERSION else 12      # 平台和最低版本之后；最低版本之后
            if len(c) >= at + 4 and struct.unpack_from("<I", c, at)[0] < sdk << 16:
                c = c[:at] + struct.pack("<I", sdk << 16) + c[at + 4:]
        out.append(c)
    body, old = b"".join(out), 32 + mach.sizeofcmds
    end = 32 + len(body)
    if end > old and (mach.first_section is None or end > min(mach.first_section, len(head)) or any(head[old:end])):
        raise NoRoom("%s 没有空间改它加载的库。" % name)
    new = bytearray(head)
    new[32:max(end, old)] = body + b"\0" * (old - end)
    struct.pack_into("<II", new, 16, len(out), len(body))
    return bytes(new)


def slices(data):
    """fat Mach-O 的 [(cpu, 子类型, 偏移, 大小)]；别的都是 []，切片不在
    文件里面的也是。"""
    if data[:4] not in (FAT, FAT_64) or len(data) < 8:
        return []
    wide = data[:4] == FAT_64
    form, count = (">IIQQII" if wide else ">IIIII"), struct.unpack_from(">I", data, 4)[0]
    step = struct.calcsize(form)
    if not 0 < count <= 16 or len(data) < 8 + count * step:
        return []
    out = [struct.unpack_from(form, data, 8 + i * step)[:4] for i in range(count)]
    return out if all(at + size <= len(data) for _, _, at, size in out) else []


def changed_file(data, name="它", **changes):
    """整个 Mach-O，thin 或 fat，每个 64 位切片的加载命令都照 `changed`
    改。"""
    if codesign.is_thin(data):
        head = codesign.head_of(data)
        return changed(head, len(data), name, **changes) + data[len(head):]
    out = bytearray(data)
    for _, _, at, size in slices(data):
        piece = data[at:at + size]
        if codesign.is_thin(piece):
            head = codesign.head_of(piece)
            out[at:at + len(head)] = changed(head, size, name, **changes)
    return bytes(out)
