# encoding=utf-8
"""
明文中转工具（GUI · 双模式）

模式一「上传中转」：把加密目录转成明文副本，供浏览器上传到算法平台。
模式二「AI 工作区」：把 GitLab 拉下来的加密仓库转成 AI 可读可改的明文工作区，
                    AI 改完后再回写进仓库（驱动会自动重新加密）。

原理（实测于 TSD/TEC 透明加密）：
    python 读源文件（驱动对授权进程透明解密）
      -> 写成 xxx.bin（不受控扩展名，落盘不被加密）
      -> 确认中间副本没有加密头
      -> os.replace 改名（只动元数据，保持明文）
      -> 浏览器视角校验 + sha256 校验

⚠ 为什么核心逻辑全部写在本文件里：
    本目录同样是加密目录。核心逻辑以前放在 plaintext_core.py，那个 .py 落盘后被
    加密成密文，import 只能命中过期的 __pycache__，一旦缓存失效或源码改动，工具就
    整体失效（2026-12-05 实测）。.pyw 不在受控扩展名列表里，落盘始终是明文，
    所以逻辑内联于此，不再依赖任何同目录 .py 模块。

⚠ 为什么校验一定要走浏览器：
    驱动会给 python 这类进程透明解密，所以「python 读到明文」不代表磁盘上是明文。
    实测：python 写出的 .py，python 读是明文，浏览器读到 %TSD-Header-###%。
    只有浏览器（也就是上传平台）读到的才算数。

⚠ 为什么不再逐文件启动浏览器：
    实测 15 个文件：纯复制 0.03s，逐文件启动 Chrome 要 17s。
    现在改成「一次 Chrome 启动、一个页面里批量 fetch 全部副本」，
    1 秒左右完成，且耗时与文件数量基本无关。
"""
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import base64
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

VERSION = "1.4.1"

# tkinter 只在开图形界面时才用得上。命令行模式（--convert / --head / --probe /
# --diag / --selftest）必须能在没有 tkinter 的机器上照常跑完 —— 自带 Python 的
# tcl/tk 可能缺失或被安全软件破坏，那种机器上只剩命令行这一条路。
_TK_OK = True
_TK_ERR = ""
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except Exception as _exc:       # 精简版 Python 常常没带 tcl/tk
    _TK_OK = False
    _TK_ERR = repr(_exc)

    class _StubMeta(type):
        """tkinter 缺失时的替身：任何属性都返回一个可继承的占位类。

        模块里有 class App(tk.Tk) / class UploadTab(..., tk.Frame)，导入阶段必须
        能拿到「类」；真正实例化时再抛出带原文的异常。命令行路径完全不碰 tk，
        行为不受影响。
        """

        def __getattr__(cls, item):
            return _StubMeta("tk_" + item, (_Stub,), {})

    class _Stub(metaclass=_StubMeta):
        def __init__(self, *a, **k):
            raise RuntimeError("无法加载图形界面（tkinter）：" + _TK_ERR)

    class _StubModule:
        def __getattr__(self, item):
            return _StubMeta("tk_" + item, (_Stub,), {})

    tk = _StubModule()
    filedialog = messagebox = ttk = _StubModule()


def _tk_missing_msg():
    """tkinter 不可用时给人看的说明（图形界面起不来，但命令行仍可用）。"""
    return ("启动失败：无法加载图形界面（tkinter）。\n\n"
            "请安装官方 Python 3.8+（安装时勾选 tcl/tk 与 Add python.exe to PATH），"
            "或换一台装了完整 Python 的电脑。\n\n"
            "命令行仍然可用（不需要图形界面）：\n"
            "    python\\python.exe stage-gui.pyw --convert <源目录> <目标目录>\n"
            "或直接运行包里的「明文转换(命令行).cmd」。\n\n"
            "系统返回：" + _TK_ERR)

TOOLS = os.path.dirname(os.path.abspath(__file__))
TEMP = os.environ.get("TEMP", tempfile.gettempdir())
UPLOAD_ROOT = os.path.join(TEMP, "上传中转")
WORK_ROOT = os.path.join(TEMP, "明文工作区")
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
CRASH_LOG = os.path.join(TEMP, "明文中转工具-crash.log")


def _show_fatal(text):
    """主循环之外的致命错误也要让人看得见：先试 Tk，再退回 Win32 弹窗。"""
    try:
        import tkinter as _tk
        from tkinter import messagebox as _mb
        _r = _tk.Tk()
        _r.withdraw()
        _mb.showerror("明文中转工具", text)
        _r.destroy()
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.MessageBoxW(None, text, "明文中转工具", 0x10)
    except Exception:
        try:
            sys.stderr.write(text + "\n")
        except Exception:
            pass


def _crash(where):
    """把未捕获异常写进 %TEMP% 下的日志（UTF-8），返回 traceback 文本。"""
    import time
    import traceback
    tb = traceback.format_exc()
    try:
        with open(CRASH_LOG, "a", encoding="utf-8") as fh:
            fh.write("%s  %s\n%s\n\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), where, tb))
    except Exception:
        pass
    return tb

SKIP_DIRS = {".git", ".svn", ".hg", ".idea", ".vs", "__pycache__", "node_modules",
             ".venv", "venv", "env", ".mypy_cache", ".pytest_cache", "dist", "build",
             "cmakefiles", ".cmake", "out", "obj", "binaries", "intermediate"}

# 构建/依赖目录的家族名：build-deps、build-portable、build_verify …
# 这些不是源码，复制它们纯属浪费。（实测 AutoMeasureSim：build-deps 里
# 24564 个第三方头文件 / 374MB，占整个仓库文件数的 97%。）
SKIP_PREFIX = ("build-", "build_")

# v1.3.3：--all 打开时连依赖目录一起转换（默认关闭，只在明确要完整副本时用）。
INCLUDE_BUILD_DIRS = False

# FILE_ATTRIBUTE_REPARSE_POINT：junction / 符号链接目录
REPARSE = 0x400


def _is_reparse(path):
    """目录是不是 junction / 符号链接。

    build-deps 就常是指向外部依赖库的 junction。os.walk 默认会钻进去，
    把两万多个第三方文件当成项目源码复制一遍 —— 这是「AI 工作区特别慢」
    的头号原因。跳过它只损失依赖库的副本，不影响源码。
    """
    try:
        if os.path.islink(path):
            return True
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & REPARSE)
    except OSError:
        return True          # 连属性都读不到，干脆别往下走


def _prune(root, names, skip=SKIP_DIRS, tally=None):
    """原地过滤 os.walk 的 dirs 列表，返回要保留的子目录名。

    tally 不为 None 时，把被跳过的完整路径塞进去，界面上就能告诉用户
    「跳过了哪些目录、省了多少文件」。
    """
    kept = []
    for d in names:
        full = os.path.join(root, d)
        low = d.lower()
        skip_here = ((low in skip or low.startswith(SKIP_PREFIX))
                     and not INCLUDE_BUILD_DIRS)
        if skip_here or _is_reparse(full):
            if tally is not None:
                tally.append(full)
            continue
        kept.append(d)
    return kept

BG = "#eef2f7"
CARD = "#ffffff"
BORDER = "#dbe3ec"
INK = "#0f172a"
MUTED = "#64748b"
ACCENT = "#2563eb"
ACCENT_DARK = "#1d4ed8"
OK = "#15803d"
BAD = "#b91c1c"
FONT = "Microsoft YaHei UI"

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass


# ---------------- 明文中转核心（内联，不依赖同目录 .py） ----------------

TSD_HEADER = b"%TSD-Header-###%"
CHUNK = 1024 * 1024

CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def _iter_files(base, skip=SKIP_DIRS, tally=None):
    """递归列出 base 下的普通文件（跳过依赖/缓存目录与 junction）。"""
    for root, dirs, files in os.walk(base):
        dirs[:] = _prune(root, dirs, skip, tally)
        for name in files:
            yield os.path.join(root, name)


# 会被透明加密驱动「盯上」的扩展名。写这些名字时驱动会强制加密，
# 所以副本必须改名（加 .txt）才能保住明文。
#
# 其余扩展名（.docx/.pdf/.zip/.png/.mp4 …）不受管控，落到磁盘就是明文，
# 完全可以、也应该保留原文件名——否则 Word/PDF 阅读器/平台会认不出格式。
CONTROLLED_EXT = {
    ".py", ".pyw", ".cpp", ".c", ".h", ".hpp", ".cs", ".java", ".go", ".rs",
    ".js", ".ts", ".tsx", ".jsx", ".php", ".rb", ".lua", ".m", ".swift", ".kt",
    ".sql", ".sh", ".ps1", ".bat", ".cmd", ".pl", ".r",
    ".doc", ".xls", ".ppt", ".dwg", ".dxf", ".sch", ".pcb", ".step", ".stp",
}


# 探测用的扩展名：写一个同内容的小文件，再用浏览器读回头 16 字节，
# 带头的是密文的扩展名就是「本机写盘即被加密」的受控扩展名。
PROBE_EXTS = (
    ".py", ".pyw", ".cpp", ".c", ".h", ".hpp", ".hxx", ".inl", ".ipp", ".cu", ".cuh",
    ".cs", ".java", ".go", ".rs", ".js", ".ts", ".tsx", ".jsx", ".php", ".rb", ".lua",
    ".m", ".swift", ".kt", ".sql", ".sh", ".ps1", ".bat", ".cmd", ".pl", ".r", ".cmake",
    ".txt", ".md", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".csv", ".log",
    ".bin", ".dat", ".plain", ".tmp",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".dwg", ".dxf", ".step", ".stp", ".png", ".jpg", ".zip", ".rar", ".7z",
    ".mp4", ".exe", ".dll", ".lib", ".obj", ".so", ".a",
)

# 候选安全后缀：按顺序挑第一个「本机不受控」的。
SAFE_SUFFIX_CANDIDATES = (".txt", ".plain", ".dat", ".bin", ".log", ".md", ".tmp")

ENV_CACHE = os.path.join(TEMP, "encdlp-env-probe.json")

# 当前生效的环境探测结果。controlled 为 None 表示还没探测（退回内置清单）。
ENV = {"controlled": None, "safe_suffix": ".txt", "browser": False, "fallback": True,
       "unreadable": [], "machine": "", "time": 0}
_ENV_MEMO = None


def _is_controlled_ext(ext, env=None):
    """ext（可带点、大小写随意）在本机会不会被驱动加密。"""
    env = env or ENV
    ext = (ext or "").lower()
    controlled = env.get("controlled")
    if controlled is None:
        return ext in CONTROLLED_EXT
    return ext in controlled


def _suffix_list(env=None):
    """可能出现在副本名末尾的安全后缀（第一个是当前选用的）。"""
    env = env or ENV
    sufs = []
    if env.get("safe_suffix"):
        sufs.append(env["safe_suffix"])
    for s in SAFE_SUFFIX_CANDIDATES:
        if s not in sufs:
            sufs.append(s)
    return sufs


def _upload_name(rel, env=None):
    """决定副本的文件名。

    * 本机受控扩展名（探测得出，常见是 .py/.cpp/.h/.c）：写原名会被驱动重新加密，
      所以加一个本机不受控的安全后缀，明文才保得住；
    * 其它扩展名（.hpp/.docx/.pdf/.zip/.csv …）：保持原名，这样上传后
      Word / PDF 阅读器 / 平台能正常识别，不需要手动改名。

    以前这里写死了一份 40 个扩展名的清单，和本机实测（只有 4 个）严重不符，
    现在改成按机器探测（probe_env），没探测到才退回内置清单。
    """
    if _is_controlled_ext(os.path.splitext(rel)[1], env):
        suf = (env or ENV).get("safe_suffix") or ".txt"
        return rel + suf
    return rel


def _helper_name(base, env=None):
    """工具自己写的说明文件：.txt 若在本机受控，就换成安全后缀。"""
    env = env or ENV
    ext = ".txt"
    if env.get("controlled") is not None and ext in env["controlled"]:
        ext = env.get("safe_suffix") or ".txt"
    return base + ext


def env_text(env=None):
    """把探测结果写成一行日志。"""
    env = env or ENV
    readers = env.get("readers") or []
    tail = "（裁判：%s）" % "、".join(readers) if readers else ""
    if env.get("fallback"):
        return ("加密环境：未探测（没有 Chrome/Edge，自带 exe 与 PowerShell 也读不了文件），"
                "按内置受控清单处理" + tail)
    controlled = env.get("controlled") or []
    return ("加密环境：受控扩展名 %d 个（%s），安全后缀 %s%s"
            % (len(controlled), "、".join(controlled) or "无",
               env.get("safe_suffix") or "无（这台机器没有安全后缀可用）", tail))


def probe_env(on_line=None, force=False):
    """探测本机加密驱动：哪些扩展名「写盘即被加密」，哪个后缀是安全的。

    做法：在 TEMP 里写一批同内容、不同扩展名的小文件，用浏览器（不在白名单里，
    看到的就是磁盘真相）读回头 16 字节。带头的是密文 ⇒ 该扩展名受控。

    结果缓存 24 小时（按机器名区分），避免每次转换都多跑一次浏览器。
    """
    global _ENV_MEMO
    if _ENV_MEMO is not None and not force:
        return _ENV_MEMO
    machine = os.environ.get("COMPUTERNAME", "")
    if not force and os.path.isfile(ENV_CACHE):
        try:
            with open(ENV_CACHE, encoding="utf-8") as fh:
                cached = json.load(fh)
            if (isinstance(cached, dict) and cached.get("machine") == machine
                    and "controlled" in cached
                    and time.time() - float(cached.get("time") or 0) < 86400):
                _ENV_MEMO = cached
                if on_line:
                    on_line(env_text(cached))
                return cached
        except Exception:
            pass

    work = tempfile.mkdtemp(prefix="encdlp-probe-")
    payload = b"encdlp-probe-plaintext-0123456789\n" * 4
    paths = {}
    try:
        for i, ext in enumerate(PROBE_EXTS):
            p = os.path.join(work, "p%03d%s" % (i, ext))
            try:
                with open(p, "wb") as fh:
                    fh.write(payload)
                paths[ext] = p
            except OSError:
                continue
        heads = _truth_heads(list(paths.values()), wait_seconds=60)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if not heads:
        env = {"time": time.time(), "machine": machine, "controlled": None,
               "safe_suffix": ".txt", "browser": False, "fallback": True,
               "unreadable": [], "readers": []}
        _ENV_MEMO = env
        if on_line:
            on_line(env_text(env))
        return env

    controlled, unreadable = [], []
    for ext, p in paths.items():
        h = heads.get(p)
        if h is None:
            unreadable.append(ext)
        elif h.startswith(TSD_HEADER):
            controlled.append(ext)
    safe = None
    for s in SAFE_SUFFIX_CANDIDATES:
        if s not in controlled and s not in unreadable:
            safe = s
            break
    env = {"time": time.time(), "machine": machine,
           "controlled": sorted(controlled), "unreadable": sorted(unreadable),
           "safe_suffix": safe, "browser": True, "fallback": False,
           "readers": list(_LAST_READERS)}
    try:
        with open(ENV_CACHE, "w", encoding="utf-8") as fh:
            json.dump(env, fh, ensure_ascii=False, indent=1)
    except OSError:
        pass
    _ENV_MEMO = env
    if on_line:
        on_line(env_text(env))
    return env


class SourceUnreadable(Exception):
    """源文件在本进程里读出来还是密文 —— 当前进程没被加密客户端放行。"""

    def __init__(self, detail, paths):
        super().__init__("源文件在本机解不开（当前进程未被加密客户端放行）")
        self.detail = detail
        self.paths = paths


def preflight_sources(paths, env=None, on_line=None, limit=24):
    """转换前抽样确认「本进程读得到明文」。

    v1.4.1：只要抽样里的受控扩展名（.py/.cpp/.h …）有**任何一个**读到密文，
    就说明当前进程没被加密客户端完整放行（常见：exe 读不了 .cpp/.h，但 .py 能读）。
    这时绝不做「部分转换、其余静默跳过」，而是中止并交给 delegate_to_python
    自动换一个真能解密的 Python 重新跑。只有在已经用 Python 启动过（--delegated）
    之后仍然读不到的文件，才记为跳过并在报告里写明原因。

    返回 (ok, 详情文本, 出问题的源文件列表)。
    """
    env = env or ENV
    pri, rest = [], []
    for p in paths:
        (pri if _is_controlled_ext(os.path.splitext(p)[1], env) else rest).append(p)

    def _spread(seq, n):
        """从 seq 里均匀取 n 个样本，避免只抽到开头清一色的 .py 而漏掉 .cpp。"""
        if n <= 0:
            return []
        if len(seq) <= n:
            return list(seq)
        step = len(seq) / float(n)
        return [seq[int(i * step)] for i in range(n)]

    sample = (_spread(pri, max(1, limit - 8)) + _spread(rest, 8))
    pri_set = set(pri)
    bad = []
    for p in sample:
        try:
            with open(_lp(p), "rb") as fh:
                head = fh.read(len(TSD_HEADER))
        except OSError as exc:
            bad.append((p, "读取失败：%s" % exc))
            continue
        if head == TSD_HEADER:
            bad.append((p, "读到的是密文"))
    detail = "\n".join("  %s — %s" % (os.path.basename(p), why) for p, why in bad[:8])
    bad_paths = [p for p, _ in bad]
    if not bad:
        if on_line:
            on_line("预检通过：抽样 %d 个源文件都能读到明文" % len(sample))
        return True, "", []

    bad_pri = [p for p in bad_paths if p in pri_set]
    if bad_pri and "--delegated" not in sys.argv:
        if on_line:
            on_line("预检：抽样 %d 个里有 %d 个读到密文（受控扩展名），"
                    "当前程序未获解密放行，改换能解密的 Python 重跑"
                    % (len(sample), len(bad)))
            for line in detail.splitlines():
                on_line("  " + line.strip())
        return False, detail, bad_paths

    if on_line:
        on_line("预检：抽样 %d 个，其中 %d 个读不到明文 —— 只跳过这些文件，"
                "其余照常转换" % (len(sample), len(bad)))
        for line in detail.splitlines():
            on_line("  " + line.strip())
    return True, detail, bad_paths


def is_encrypted(path):
    """只看磁盘文件头，判断是否带加密头。"""
    try:
        with open(path, "rb") as fh:
            return fh.read(len(TSD_HEADER)) == TSD_HEADER
    except OSError:
        return False


# ---------------- 拦截点分类（v1.3.4） ----------------
# 用户的原话是「没全部转换要显示出为什么不成功，哪里被拦截了」。所以每个跳过的文件
# 都带一个 kind，报告里按「卡在哪一步」归纳，并指名道姓说是哪个程序在拦、下一步找谁。
SKIP_KINDS = (
    ("read_blocked", "读取阶段 · 加密驱动拦截",
     "程序在这里读到的是密文，源码根本没进内存。",
     "让 IT 把上面的「读取程序」加进加密客户端白名单，或改用能解密的 Python 重跑。"),
    ("write_blocked", "写入阶段 · 输出目录写不进",
     "源文件已读出，但往输出目录写明文时被拒绝（权限 / 只读 / 同步盘）。",
     "把输出目录换到本地磁盘（别放 OneDrive 同步目录或网络盘）后重跑。"),
    ("io_busy", "读写阶段 · 文件被占用或磁盘报错",
     "重试 3 次仍拿不到这个文件（被编辑器 / 解压 / 杀软扫描占着）。",
     "关掉占用这些文件的程序后重跑。"),
    ("verify_blocked", "校验阶段 · 转出来了但裁判读不回明文",
     "落盘后加密客户端又给输出文件加了密文头，或浏览器读不到。",
     "输出目录本身被加密策略覆盖：换到 %%TEMP%% 或 U 盘重跑。"),
    ("other", "其它原因", "见下面逐条错误。", "把这份报告发给维护者。"),
)


def _reader_label():
    """当前是谁在读源文件 —— 报告里要指名道姓，IT 才知道给谁加白名单。"""
    try:
        exe = os.path.abspath(sys.executable)
    except Exception:
        exe = "-"
    return "%s（%s）" % (exe, "打包 exe" if getattr(sys, "frozen", False) else "Python")


def _skip_kind(exc=None, text=""):
    """把一次失败归到「读取 / 写入 / 占用 / 其它」中的一类。"""
    text = text or (str(exc) if exc is not None else "")
    low = text.lower()
    if (isinstance(exc, SourceUnreadable) or "密文" in text
            or "不可解密" in text or "读不成明文" in text):
        return "read_blocked"
    if isinstance(exc, OSError):
        if (getattr(exc, "winerror", None) in TRANSIENT_WINERR
                or exc.errno in (errno.EACCES, errno.EBUSY, errno.EAGAIN)):
            return "io_busy"
    if "写入" in text or "denied" in low or "permission" in low or "拒绝" in text:
        return "write_blocked"
    return "other"


def _kind_title(kind):
    for k, title, _why, _todo in SKIP_KINDS:
        if k == kind:
            return title
    return "其它原因"


def _kind_counts(rows, default="other"):
    out = {}
    for r in rows or []:
        k = (r.get("kind") if isinstance(r, dict) else None) or default
        out[k] = out.get(k, 0) + 1
    return out


def _cause_summary(skipped=(), blocked=(), unverified=()):
    """一句话说清「为什么没全转出来」，给命令行和界面用。"""
    counts = {}
    for k, n in _kind_counts(skipped, "read_blocked").items():
        title = _kind_title(k)
        counts[title] = counts.get(title, 0) + n
    for _k, n in _kind_counts(blocked, "verify_blocked").items():
        counts["校验阶段 · 裁判读不回明文"] = counts.get("校验阶段 · 裁判读不回明文", 0) + n
    if unverified:
        counts["校验阶段 · 没能复核"] = len(unverified)
    if not counts:
        return "无"
    parts = ["%s %d 个" % (k, n)
             for k, n in sorted(counts.items(), key=lambda kv: -kv[1])]
    return "；".join(parts)


def _find_chrome():
    """找本机可用的 Chromium 内核浏览器。

    先查常见安装路径，再查注册表 App Paths —— 用户可能装在非默认盘符。
    找不到返回 None，调用方要能降级到「仅哈希校验」。
    """
    for c in CHROME_CANDIDATES:
        try:
            if c and os.path.isfile(c):
                return c
        except (OSError, ValueError):
            continue
    if os.name == "nt":
        try:
            import winreg
            for exe in ("chrome.exe", "msedge.exe"):
                for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                    key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\%s" % exe
                    try:
                        with winreg.OpenKey(hive, key) as k:
                            path = (winreg.QueryValue(k, None) or "").strip().strip('"')
                        if path and os.path.isfile(path):
                            return path
                    except OSError:
                        continue
        except Exception:
            pass
    return None


def _file_url(path):
    """本地路径 → 浏览器能直接 fetch 的 file:// URL（正确转义空格与中文）。"""
    p = os.path.abspath(path).replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    return "file://" + urllib.parse.quote(p, safe="/:~!$&'()*+,;=@-._")


def _browser_heads(paths, wait_seconds=25):
    """一次无头浏览器启动，批量读取多个文件的头 16 字节。

    为什么必须走浏览器：
        透明加密驱动会给 python 这类进程做透明解密，所以「python 读到明文」
        并不代表文件在磁盘上是明文。实测：python 写出的 .py，python 读是明文，
        浏览器读到的却是 %TSD-Header-###%。必须以浏览器（上传平台）视角为准。

    为什么批量：
        每启动一次 Chrome 约 1 秒；逐文件启动 15 个文件就要 15 秒以上。
        把所有文件放进同一个页面里 fetch，只启动一次，耗时与文件数量基本无关。

    返回 {绝对路径: 前 16 字节 或 None}；Chrome 不可用/超时则返回 {}。
    """
    paths = list(paths)
    chrome = _find_chrome()
    if not chrome or not paths:
        return {}

    work = tempfile.mkdtemp(prefix="tsd-check-")
    profile = os.path.join(work, "prof")
    page = os.path.join(work, "p.html")
    try:
        script = (
            "(async()=>{const fs=%s;const out=[];"
            "for(const f of fs){let h='ERR';try{const r=await fetch(f);"
            "const b=new Uint8Array(await r.arrayBuffer());"
            "h=b.length?Array.from(b.slice(0,16)).map(x=>x.toString(16).padStart(2,'0')).join(''):'EMPTY';"
            "}catch(e){h='ERR';}out.push(h);}"
            "document.getElementById('out').textContent='HEADHEX'+out.join(',')+'ENDHEAD';"
            "})();" % json.dumps([_file_url(p) for p in paths])
        )
        with open(page, "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><meta charset=utf-8><pre id=out>PENDING</pre>"
                     "<script>" + script + "</script>")

        proc = subprocess.Popen(
            [chrome, "--headless=new", "--disable-gpu", "--no-first-run",
             "--disable-extensions", "--allow-file-access-from-files",
             "--user-data-dir=" + profile,
             "--virtual-time-budget=%d" % (max(5, wait_seconds) * 1000),
             "--dump-dom", _file_url(page)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            out, _ = proc.communicate(timeout=wait_seconds + 20)
        except Exception:
            proc.kill()
            return {}

        blob = search_head(out)
        if blob is None:
            return {}
        parts = blob.split(",")
        result = {}
        for path, head_hex in zip(paths, parts):
            head_hex = head_hex.strip()
            if head_hex == "EMPTY":
                result[path] = b""        # 0 字节文件：读成功，就是空的，不是密文
                continue
            try:
                result[path] = bytes.fromhex(head_hex) if head_hex else None
            except ValueError:
                result[path] = None       # 'ERR'：浏览器打不开这个文件
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _browser_heads_batched(paths, on_progress=None, batch=600, workers=3):
    """大目录分批做浏览器校验。

    一次塞太多 URL 会超出 --virtual-time-budget，浏览器直接超时返回空，
    结果就是「看起来校验过了其实没校验」。所以分批 + 并发。

    返回 (heads, failed_paths)：failed_paths 是整批都没跑成的那些路径，
    调用方要把它们算作「未能校验」，不能当成通过。
    """
    paths = list(paths)
    if not paths:
        return {}, []
    chunks = [paths[i:i + batch] for i in range(0, len(paths), batch)]
    out, failed = {}, []
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for chunk, part in zip(chunks, pool.map(
                lambda c: _browser_heads(c, wait_seconds=90), chunks)):
            if part:
                out.update(part)
                done += len(part)
                if on_progress:
                    on_progress(done, len(paths))
            else:
                # 整批失败：缩小批次再试一次，仍失败就如实记为未校验
                half = [chunk[i:i + 150] for i in range(0, len(chunk), 150)]
                got = {}
                with ThreadPoolExecutor(max_workers=workers) as pool2:
                    for sub, p2 in zip(half, pool2.map(
                            lambda c: _browser_heads(c, wait_seconds=120), half)):
                        if p2:
                            got.update(p2)
                        else:
                            failed.extend(sub)
                out.update(got)
                done += len(got)
                if on_progress:
                    on_progress(done, len(paths))
    return out, failed


def search_head(blob):
    """从 --dump-dom 的输出里取出 HEADHEX...ENDHEAD 之间的内容。"""
    m = re.search(rb"HEADHEX([^<]*)ENDHEAD", blob or b"")
    return m.group(1).decode("ascii", "replace") if m else None


# ---------------- 非白名单读者（裁判） ----------------
# 驱动只给白名单进程（python 等）透明解密，所以「python 读到明文」不代表磁盘上
# 是明文。浏览器是首选裁判；但浏览器可能没装、被加白、读不了 file://，
# 所以再备两个同样不在白名单里的读者：自带 exe 与 PowerShell。
# 合并规则：只要有任何一个读者看到密文，就按密文处理（宁可多改名，不可放密文上传）。

_UNSET = object()
_LAST_READERS = []


def _is_cipher(head):
    return head is not None and head.startswith(TSD_HEADER)


def _usable(part):
    """一个读者「一个文件都没读出来」时不能当裁判。

    PowerShell 被锁、exe 被拦、浏览器没起来，都会让所有文件都变成 None；
    照单全收就会把整批文件误判成密文并触发无意义的自愈。
    """
    return bool(part) and any(h is not None for h in part.values())


def _merge_heads(parts):
    """合并多个读者的结果，parts 按可信度从高到低排列（浏览器 → 自带 exe → PowerShell）。

    规则：
      * 任何一个读者看到密文头 → 判密文。宁可多改名，不可放密文上传。
      * 都没看到密文 → 采用「优先级最高、且真的读到了字节」的那个读者的结果；
        读不到（None）不代表密文，不能因此把别人已经读通的明文判成坏文件。
      * 谁都没读到 → None，按读不到处理。
    """
    out = {}
    for part in parts:
        for path, head in (part or {}).items():
            prev = out.get(path, _UNSET)
            if prev is _UNSET:
                out[path] = head
            elif _is_cipher(prev):
                continue                      # 已经是密文，不再改
            elif _is_cipher(head):
                out[path] = head              # 密文优先
            elif prev is None:
                out[path] = head              # 之前没人读到，现在有人读到了
            # 否则保留优先级更高的读者的结果
    return out


def _self_exe():
    """本工具的 exe（不在白名单里，可以当裁判）。找不到返回 None。"""
    if getattr(sys, "frozen", False):
        p = os.path.abspath(sys.executable)
        return p if os.path.isfile(p) else None
    try:
        with open(os.path.join(TOOLS, "exe.txt"), encoding="utf-8") as fh:
            p = fh.read().strip()
        if p and os.path.isfile(p):
            return p
    except OSError:
        pass
    bases = [TOOLS, os.path.dirname(TOOLS),
             os.path.dirname(os.path.abspath(sys.executable)),
             os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))]
    for base in bases:
        p = os.path.join(base, "明文中转工具.exe")
        if os.path.isfile(p):
            return p
    return None


def _read_head_file(path, wanted):
    """读 --head / PowerShell 写出的「路径<TAB>hex 或 ERR」清单。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return {}
    result = {}
    for line in lines:
        if "\t" not in line:
            continue
        p, _, hx = line.partition("\t")
        if p not in wanted:
            continue
        hx = hx.strip()
        if hx == "ERR" or not hx:
            result[p] = None
            continue
        try:
            result[p] = bytes.fromhex(hx)
        except ValueError:
            result[p] = None
    return result


_EXE_HEADS_OK = None


def _exe_heads(paths, _probe=False):
    """用自带 exe 读文件头。exe 不在白名单里，看到的就是磁盘真相。

    先做一次能力探测：老版本 exe 不认识 --head，会直接开图形界面，
    所以必须确认它「听得懂 --head」才敢用（探测失败就记下来，不再重试）。
    """
    global _EXE_HEADS_OK
    exe = _self_exe()
    if not exe or not paths or _EXE_HEADS_OK is False:
        return {}
    work = tempfile.mkdtemp(prefix="encdlp-head-")
    lst = os.path.join(work, "list.txt")
    out = os.path.join(work, "heads.out")       # 故意不带扩展名，避免被驱动盯上
    try:
        with open(lst, "w", encoding="utf-8-sig", newline="\n") as fh:
            for p in paths:
                fh.write(p.replace("\n", " ") + "\n")
        subprocess.run([exe, "--head", lst, out],
                       timeout=15 if _probe else max(180, len(paths) // 20),
                       creationflags=CREATE_NO_WINDOW)
        got = _read_head_file(out, set(paths))
        if _probe:
            # 探测：清单里那个不存在的路径必须被回报成 ERR，才说明它真跑了 --head
            ok = bool(got) and all(v is None for v in got.values())
            _EXE_HEADS_OK = ok
            return got if ok else {}
        return got
    except Exception:
        if _probe:
            _EXE_HEADS_OK = False
        return {}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _ps_heads(paths):
    """exe 也起不来时，用 PowerShell 读文件头（它同样不在白名单里）。"""
    if os.name != "nt" or not paths:
        return {}
    work = tempfile.mkdtemp(prefix="encdlp-head-")
    lst = os.path.join(work, "list.txt")
    out = os.path.join(work, "heads.out")
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$out=New-Object System.Collections.ArrayList;"
        "foreach($f in [IO.File]::ReadAllLines($env:ENCDLP_LIST)){"
        "$h='ERR';"
        "try{"
        "$p=$f; if($f -match '^[A-Za-z]:\\\\'){ $p='\\\\?\\'+$f };"
        "$fs=[IO.File]::OpenRead($p);"
        "try{ $buf=New-Object byte[] 16; $n=$fs.Read($buf,0,16) } finally { $fs.Close() };"
        "if($n -gt 0){ $h=(($buf[0..($n-1)]) | ForEach-Object { $_.ToString('x2') }) -join '' }"
        "else { $h='' }"
        "} catch { $h='ERR' };"
        "[void]$out.Add($f + \"`t\" + $h)"
        "};"
        "[IO.File]::WriteAllLines($env:ENCDLP_OUT, $out)"
    )
    try:
        with open(lst, "w", encoding="utf-8-sig", newline="\n") as fh:
            for p in paths:
                fh.write(p.replace("\n", " ") + "\n")
        cands = [shutil.which("powershell.exe"), shutil.which("pwsh.exe"),
                 r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"]
        for exe in cands:
            if not exe or not os.path.isfile(exe):
                continue
            try:
                subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                               timeout=max(180, len(paths) // 20),
                               creationflags=CREATE_NO_WINDOW,
                               env=dict(os.environ, ENCDLP_LIST=lst, ENCDLP_OUT=out))
            except Exception:
                continue
            got = _read_head_file(out, set(paths))
            if got:
                return got
        return {}
    except Exception:
        return {}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _foreign_heads(paths, with_names=False):
    """浏览器之外的裁判：自带 exe、PowerShell。一个能用就够。"""
    paths = list(paths)
    parts, names = [], []
    if _EXE_HEADS_OK is None and paths:
        # 能力探测用一个必定读不到的路径：老 exe 会开界面，15 秒后被杀掉
        ghost = os.path.join(TEMP, "encdlp-head-probe-does-not-exist")
        try:
            _exe_heads([ghost], _probe=True)
        except Exception:
            pass
    for fn, nm in ((_exe_heads, "自带exe"), (_ps_heads, "PowerShell")):
        try:
            part = fn(paths)
        except Exception:
            part = {}
        if _usable(part):
            parts.append(part)
            names.append(nm)
            break
    merged = _merge_heads(parts)
    return (merged, names) if with_names else merged


def _truth_heads(paths, wait_seconds=25):
    """所有「非白名单读者」的合并结果（浏览器 + 自带 exe + PowerShell）。"""
    global _LAST_READERS
    paths = list(paths)
    if not paths:
        _LAST_READERS = []
        return {}
    parts, names = [], []
    try:
        b = _browser_heads(paths, wait_seconds=wait_seconds)
    except Exception:
        b = {}
    if _usable(b):
        parts.append(b)
        names.append("浏览器")
    f, fnames = _foreign_heads(paths, with_names=True)
    if f:
        parts.append(f)
        names.extend(fnames)
    _LAST_READERS = names
    return _merge_heads(parts)


def _browser_verify(dest, items):
    """用浏览器视角校验每个上传副本是不是明文。

    返回 (问题文件相对路径列表, 是否真的执行了浏览器校验)。
    """
    if not items:
        return [], False
    heads = _truth_heads([it["final"] for it in items])
    if not heads:
        return [], False
    bad = []
    for it in items:
        head = heads.get(it["final"])
        if head is None or head.startswith(TSD_HEADER):
            bad.append(os.path.relpath(it["final"], dest))
    return bad, True


def _lp(path):
    """超长路径加 Windows 长路径前缀，避免 MAX_PATH 报错。"""
    if os.name != "nt" or len(path) < 240:
        return path
    p = os.path.abspath(path)
    if p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + p[2:]
    return "\\\\?\\" + p


def _unique_name(name, used):
    """避免两个源文件映射到同一个上传文件名（例如 a.py 与它自己的 a.py.txt）。"""
    key = name.lower()
    if key not in used:
        used.add(key)
        return name
    base, ext = os.path.splitext(name)
    i = 2
    while True:
        cand = "%s(%d)%s" % (base, i, ext)
        if cand.lower() not in used:
            used.add(cand.lower())
            return cand
        i += 1


# 杀毒软件 / 搜索索引 / 加密驱动会短暂独占刚写完的文件，
# 这类错误重试一两次就过去了；真正的权限问题重试也没用。
TRANSIENT_WINERR = (5, 32, 33, 145)


def _is_transient_io(exc):
    if getattr(exc, "winerror", None) in TRANSIENT_WINERR:
        return True
    return getattr(exc, "errno", None) in (errno.EACCES, errno.EBUSY, errno.EAGAIN)


def _materialize(src_file, final, on_line=None, tries=3):
    """把 src_file 读成明文写到 final，返回 (最终路径, 大小, sha256, 源文件头 hex)。

    读源（驱动对 python 透明解密）-> 写 <final>.bin（不受控扩展名）
    -> 确认中间副本没有加密头 -> os.replace 改名（只动元数据）。

    注意：这里的文件头检查只能证明「python 看到的」是明文，
    真正的明文判定要等 _browser_verify（浏览器视角）。

    v1.3.3：目标文件被独占（WinError 32/33/5/145）时退避重试，
    不再因为「杀毒软件正在扫这个文件」就整份丢掉。
    """
    def _copy_once():
        os.makedirs(_lp(os.path.dirname(final)), exist_ok=True)
        tmp = final + ".bin"
        digest = hashlib.sha256()
        size = 0
        with open(_lp(src_file), "rb") as fi, open(_lp(tmp), "wb") as fo:
            first = fi.read(len(TSD_HEADER))
            if first == TSD_HEADER:
                # 源文件本身在本机解不开，别浪费时间拷贝整份
                fo.close()
                try:
                    os.remove(_lp(tmp))
                except OSError:
                    pass
                raise OSError("源文件在本机不可解密（读取到的仍是密文）")
            fo.write(first)
            digest.update(first)
            size += len(first)
            while True:
                chunk = fi.read(CHUNK)
                if not chunk:
                    break
                fo.write(chunk)
                digest.update(chunk)
                size += len(chunk)

        if is_encrypted(tmp):
            try:
                os.remove(_lp(tmp))
            except OSError:
                pass
            raise OSError("中间副本仍被加密，转换未生效")

        if os.path.exists(_lp(final)):
            os.remove(_lp(final))
        os.replace(_lp(tmp), _lp(final))
        return final, size, digest.hexdigest(), first.hex()

    last = None
    for attempt in range(max(1, tries)):
        try:
            return _copy_once()
        except OSError as exc:
            last = exc
            if attempt + 1 >= tries or not _is_transient_io(exc):
                raise
            time.sleep(0.35 * (attempt + 1))
            if on_line:
                on_line("重试 %s（%s）" % (os.path.basename(src_file), exc))
    raise last


def stage(src, dst, on_line=None, on_progress=None, env=None, preflight=True):
    """把 src 目录里的文件读成明文写到 dst。

    文件名策略见 _upload_name；同名冲突会自动加 (2)(3) 序号。
    junction 与构建目录会被跳过，跳过的清单放在 skippedDirs 里。
    on_progress(done, total) 每完成一个文件回调一次，界面用它画百分比进度条。
    preflight=True 时先抽样确认「本进程读得到明文」，读不到立刻抛 SourceUnreadable，
    绝不做「看起来成功、其实丢了一堆 .cpp/.py」的转换。
    返回 {"items": [...], "skipped": [...], "skippedDirs": [...]}。

    为什么用线程池：
        单个文件的耗时几乎全花在 open/read/write 这类系统调用上
        （加密驱动每次 open 都要做一次解密判定，约 4ms），这段时间 CPython
        是释放 GIL 的，所以并发能近似线性加速。
        实测 1000 个小文件：串行 6.9s → 8 线程 1.5s。
        文件名仍由主线程预先分配，结果顺序与串行完全一致。
    """
    if not src or not dst:
        raise ValueError("源目录和目标目录都不能为空")
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    if not os.path.isdir(src):
        raise FileNotFoundError("源目录不存在: %s" % src)
    os.makedirs(_lp(dst), exist_ok=True)
    env = env or ENV

    skipped_dirs = []
    paths = list(_iter_files(src, tally=skipped_dirs))

    # 预检：受控扩展名一个都读不出来 = 当前进程没被放行，整批中止；
    # 只是个别文件读不到 = 只跳过这些，其余照常转换（v1.3.3）。
    preskip = {}
    if preflight and paths:
        ok, detail, bad_paths = preflight_sources(paths, env, on_line)
        if not ok:
            raise SourceUnreadable(detail, bad_paths)
        preskip = {p: "源文件在本机不可解密（预检读到密文）" for p in bad_paths}

    # 先单线程定好目标名，保证 _unique_name 的结果稳定可复现
    used = set()
    plan = []
    pre_rows = []
    for path in paths:
        rel = os.path.relpath(path, src)
        if path in preskip:
            pre_rows.append({"file": rel, "src": path, "error": preskip[path],
                             "kind": "read_blocked"})
            if on_line:
                on_line("跳过 %s：%s" % (rel, preskip[path]))
            continue
        plan.append((path, rel, os.path.join(dst, _unique_name(_upload_name(rel, env), used))))

    def _one(job):
        path, rel, final = job
        try:
            final, size, sha, head = _materialize(path, final)
            return ({"rel": rel, "src": path, "size": size, "sha256": sha,
                     "head": head, "final": final}, None)
        except Exception as exc:
            return (None, {"file": rel, "src": path, "error": str(exc),
                           "kind": _skip_kind(exc)})

    total = len(plan)
    results = [None] * total
    done = 0
    workers = min(8, max(2, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        fut_map = {pool.submit(_one, job): i for i, job in enumerate(plan)}
        for fut in as_completed(fut_map):
            results[fut_map[fut]] = fut.result()
            done += 1
            if on_progress:
                on_progress(done, total)

    # 预检抽样没抽到、但转换时撞上读成密文的文件（例如抽样的 .py 是明文，
    # 而 .cpp 全部是密文）：不能只转出一部分就结束，立刻中止并换 Python 重跑。
    if "--delegated" not in sys.argv:
        read_blocked = [err for _item, err in results
                        if err and err.get("kind") == "read_blocked"]
        if read_blocked:
            detail = "\n".join("  %s — %s" % (e.get("file", ""), e.get("error", ""))
                               for e in read_blocked[:8])
            raise SourceUnreadable(detail, [e.get("src") for e in read_blocked
                                            if e.get("src")])

    items, skipped = [], list(pre_rows)
    n_ok = 0
    for item, err in results:
        if err:
            skipped.append(err)
            if on_line:
                on_line("跳过 %s：%s" % (err["file"], err["error"]))
        else:
            items.append(item)
            n_ok += 1
            # 逐行日志在两万多个文件时会拖垮界面，只打前 30 个 + 每 500 个一条
            if on_line and (n_ok <= 30 or n_ok % 500 == 0):
                on_line("明文 %-40s -> %-34s %8.1f KB"
                        % (item["rel"], os.path.basename(item["final"]),
                           item["size"] / 1024.0))
    if on_line:
        on_line("转换完成：成功 %d，跳过 %d" % (len(items), len(skipped)))
    return {"items": items, "skipped": skipped, "skippedDirs": skipped_dirs}


def _report_skipped_dirs(tab, result):
    """把「跳过了哪些依赖/构建目录」写进日志。

    跳 junction 和 build-* 是有意的，但用户看到文件数变少容易以为丢了东西，
    所以必须显式说明。
    """
    dirs = result.get("skippedDirs") or []
    if not dirs:
        return
    tab.after(0, tab.app.log,
              "已跳过 %d 个依赖/构建目录（junction 与 build-* 不参与转换）" % len(dirs))
    for d in dirs[:10]:
        tab.after(0, tab.app.log, "  跳过: " + d)
    if len(dirs) > 10:
        tab.after(0, tab.app.log, "  …… 其余 %d 个略" % (len(dirs) - 10))


def stage_one(src_file, out_dir, on_line=None, env=None):
    """单个文件 → 明文副本。"""
    src_file = os.path.abspath(src_file)
    out_dir = os.path.abspath(out_dir)
    if not os.path.isfile(src_file):
        raise FileNotFoundError("文件不存在: %s" % src_file)
    os.makedirs(_lp(out_dir), exist_ok=True)
    env = env or ENV
    ok, detail, bad_paths = preflight_sources([src_file], env, on_line)
    if not ok or bad_paths:
        raise SourceUnreadable(detail or "源文件在本机不可解密",
                               bad_paths or [src_file])
    rel = os.path.basename(src_file)
    final = os.path.join(out_dir, _upload_name(rel, env))
    final, size, sha, head = _materialize(src_file, final)
    if on_line:
        on_line("明文 %-40s -> %-34s %8.1f KB" % (rel, os.path.basename(final), size / 1024.0))
    return {"items": [{"rel": rel, "src": src_file, "size": size, "sha256": sha,
                       "head": head, "final": final}], "skipped": []}


def _head_bad(it, head):
    """浏览器读到的头 16 字节是否说明「这份副本不是明文」。

    三种情况都算坏：
      * 浏览器打不开；
      * 带 TSD 密文头；
      * 和 python 从源文件读到的头不一样 —— 换个加密厂商（头不是 TSD）也能抓出来。
    """
    if head is None or head.startswith(TSD_HEADER):
        return True
    want = it.get("head")
    return bool(want) and head.hex() != want


def _rescue_one(it, env=None, on_line=None):
    """从源文件重新生成一个换了安全后缀的副本。成功返回 True。

    为什么必须重写而不是只改名：
        驱动是在「写入受控扩展名」的那一刻把内容加密的。文件一旦变成密文，
        再改名也不会自己变回明文（v1.2.1 只改名，实测救不回来）。
    """
    env = env or ENV
    src = it.get("src")
    if not src or not os.path.isfile(_lp(src)):
        return False
    cur = it["final"]
    for suf in _suffix_list(env):
        if cur.lower().endswith(suf):
            continue
        new_final = cur + suf
        try:
            if os.path.exists(_lp(new_final)):
                os.remove(_lp(new_final))
            _, size, sha, head = _materialize(src, new_final)
        except Exception as exc:
            if on_line:
                on_line("自愈失败 %s：%s" % (os.path.basename(cur), exc))
            continue
        try:
            os.remove(_lp(cur))
        except OSError:
            pass
        if on_line:
            on_line("自愈：%s -> %s" % (os.path.basename(cur), os.path.basename(new_final)))
        it["final"] = new_final
        it["size"] = size
        it["sha256"] = sha
        it["head"] = head
        return True
    return False


def verify_and_rescue(dest, items, env=None, on_line=None, on_progress=None):
    """浏览器视角全量校验 + 自愈。

    为什么要全量：只抽查会漏掉「大部分是明文、少数被重新加密」的情况，
    而平台上传时任何一份密文都会让整个包不可用。工作区模式以前完全没有这一步，
    所以会静默产出密文（v1.2.1 的严重 bug）。

    返回 {"blocked": [...], "unverified": [...], "checked": bool, "rescued": n,
          "readers": [...]}（readers = 这一步真正读到字节的裁判）。
    blocked = 自愈后浏览器仍读不到明文；unverified = 浏览器整批没跑成、没法判定。
    """
    if not items:
        return {"blocked": [], "unverified": [], "checked": False, "rescued": 0,
                "readers": []}
    env = env or ENV
    finals = [it["final"] for it in items]
    heads, failed = _browser_heads_batched(finals, on_progress=on_progress)
    fheads, fnames = _foreign_heads(finals, with_names=True)
    readers = (["浏览器"] if heads else []) + list(fnames)
    if fheads:
        heads = _merge_heads([heads, fheads])
        if failed:
            # 只有「非白名单读者」也读到了字节，才算替浏览器补上了校验
            failed = [p for p in failed if fheads.get(p) is None]
            if on_progress:
                on_progress(len(finals), len(finals))
    if not heads and failed:
        return {"blocked": [], "unverified": sorted(failed), "checked": False, "rescued": 0,
                "readers": readers}

    unverified = set(failed)
    bad = [it for it in items
           if it["final"] not in unverified and _head_bad(it, heads.get(it["final"]))]
    if not bad:
        return {"blocked": [], "unverified": sorted(unverified), "checked": True, "rescued": 0,
                "readers": readers}

    if on_line:
        on_line("裁判判定 %d 个副本不是明文，开始自愈（从源文件重新生成并换名）" % len(bad))
    retried = []
    for it in bad:
        if _rescue_one(it, env, on_line):
            retried.append(it)
    if retried:
        h2 = _truth_heads([it["final"] for it in retried], wait_seconds=90)
        for nm in _LAST_READERS:
            if nm not in readers:
                readers.append(nm)
        for it in retried:
            heads[it["final"]] = h2.get(it["final"])

    blocked = []
    for it in bad:
        if _head_bad(it, heads.get(it["final"])):
            blocked.append(os.path.relpath(it["final"], dest))
    return {"blocked": sorted(set(blocked)), "unverified": sorted(unverified),
            "checked": True, "rescued": len(retried), "readers": readers}


# ---------------- 通用 ----------------


def _check_plain(dest, items, env=None):
    """校验暂存结果：文件存在、没有被写入密文、哈希一致。

    这是「文件层面」的检查；是否对浏览器可读由 _browser_verify / rescue_ciphertext 保证。
    同时为改过名的文件写一份映射表。
    """
    bad = 0
    rows = []
    renamed = [(os.path.basename(it["final"]), it["rel"]) for it in items
               if os.path.basename(it["final"]) != os.path.basename(it["rel"])]
    try:
        os.makedirs(_lp(dest), exist_ok=True)
        if renamed:
            with open(_lp(os.path.join(dest, _helper_name("_文件映射", env))),
                      "w", encoding="utf-8") as fh:
                fh.write("下面这些文件的原名在这台电脑上会被加密，所以加了后缀保住明文。\n")
                fh.write("上传后把结尾的后缀去掉即可还原原名。\n\n")
                for up, orig in renamed:
                    fh.write("%s  →  %s\n" % (up, orig))
    except OSError:
        pass
    for it in items:
        final = it["final"]
        why = "OK"
        if not os.path.exists(_lp(final)):
            why = "缺失"
        else:
            try:
                with open(_lp(final), "rb") as f:
                    head = f.read(len(TSD_HEADER))
            except OSError as exc:
                head, why = b"", "读取失败: %s" % exc
            if why == "OK" and head == TSD_HEADER:
                why = "仍是密文"
            if why == "OK" and file_hash(final) != it["sha256"]:
                why = "哈希不一致"
        if why != "OK":
            bad += 1
        rows.append((it["rel"], it.get("size", 0), why))
    return bad, rows


def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} GB"


def scan_tree(path):
    """统计会被转换的文件数与字节数，顺带记下被跳过的目录。

    返回 (文件数, 字节数, 被跳过的目录列表)。
    """
    n, total, skipped = 0, 0, []
    for root, dirs, files in os.walk(path):
        dirs[:] = _prune(root, dirs, tally=skipped)
        for f in files:
            n += 1
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return n, total, skipped


def disk_usage(path):
    """统计目录在磁盘上的真实占用（包含不会被复制的依赖/构建目录）。

    清工作区必须用这个数字：scan_tree 只数「会被转换的文件」，
    会把 build-deps 这类目录排除掉，界面显示 52MB 实际却占着 708MB。
    不穿过 junction，避免把链接目标的体积重复算进来。
    """
    n, total = 0, 0
    for root, dirs, files in os.walk(path):
        kept = []
        for d in dirs:
            if _is_reparse(os.path.join(root, d)):
                continue
            kept.append(d)
        dirs[:] = kept
        for f in files:
            n += 1
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return n, total


def walk_files(base):
    out = {}
    for root, dirs, files in os.walk(base):
        dirs[:] = _prune(root, dirs)
        for f in files:
            p = os.path.join(root, f)
            out[os.path.relpath(p, base)] = p
    return out


def file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


WS_MAP_BASE = "_工作区映射"
WS_MAP_NAME = WS_MAP_BASE + ".json"


def _map_names(env=None):
    """映射表可能用的文件名：.json 受控就换安全后缀。"""
    env = env or ENV
    names = [WS_MAP_NAME]
    if env.get("controlled") is not None and ".json" in env["controlled"]:
        names.insert(0, WS_MAP_BASE + (env.get("safe_suffix") or ".txt"))
    for s in _suffix_list(env):
        cand = WS_MAP_BASE + s
        if cand not in names:
            names.append(cand)
    return names


def _tool_file_names(env=None):
    """工具自己写进副本目录的文件名，比对时必须忽略。"""
    names = set(_map_names(env))
    for base in ("_文件映射", "_转换报告"):
        names.add(_helper_name(base, env))
        for s in _suffix_list(env):
            names.add(base + s)
    return names


def save_mapping(ws, items, env=None):
    """记下「工作区里的文件名 → 仓库里的原始相对路径」，回写时据此还原。

    代码类文件进工作区时会加安全后缀（否则落盘就被加密），
    回写必须写回原名，否则仓库里会多出一堆 .txt/.plain。
    """
    mapping = {os.path.relpath(it["final"], ws): it["rel"] for it in items}
    try:
        os.makedirs(_lp(ws), exist_ok=True)
        with open(_lp(os.path.join(ws, _map_names(env)[0])), "w", encoding="utf-8") as fh:
            json.dump(mapping, fh, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return mapping


def load_mapping(ws, env=None):
    """读回 save_mapping 写的映射；不存在就返回空字典（等价于不改名）。"""
    for name in _map_names(env):
        path = os.path.join(ws, name)
        if not os.path.isfile(_lp(path)):
            continue
        try:
            with open(_lp(path), encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return {}


def orig_rel(rel, mapping, env=None):
    """工作区里的文件名 -> 仓库里的原始相对路径。

    构建时已经在映射表里的，查表即可；AI 新增的文件不在表里，但受控扩展名同样
    按约定加了安全后缀（不然落盘就被加密），所以这里也要把后缀去掉 —— 否则比对会
    把它当成「新增 .hpp.txt、同时缺 .hpp」两条，回写也会写出一个 .txt。
    """
    if rel in mapping:
        return mapping[rel]
    low = rel.lower()
    for suf in _suffix_list(env):
        if low.endswith(suf):
            stem = rel[:-len(suf)]
            if _is_controlled_ext(os.path.splitext(stem)[1], env):
                return stem
    return rel


def compute_diff(ws, src, env=None):
    """工作区相对仓库的 新增 / 修改 / 删除（按仓库原始文件名比较）。"""
    mapping = load_mapping(ws, env)
    ignore = _tool_file_names(env)
    ws_files = {}
    for rel, path in walk_files(ws).items():
        if os.path.basename(rel) in ignore:
            continue                       # 工具自己的工作区文件，不算改动
        ws_files[orig_rel(rel, mapping, env)] = path
    src_files = walk_files(src)

    added, modified = [], []
    for rel, path in ws_files.items():
        if rel not in src_files:
            added.append(rel)
            continue
        try:
            if file_hash(path) != file_hash(src_files[rel]):
                modified.append(rel)
        except OSError:
            modified.append(rel)
    deleted = [rel for rel in src_files if rel not in ws_files]
    return sorted(added), sorted(modified), sorted(deleted)


def write_report(dest, data, env=None):
    """写一份人读得懂的转换报告，返回路径（写不了返回 None）。

    报告用安全后缀命名，保证它自己不会被加密 —— 否则出事时连报告都读不了。
    """
    env = env or ENV
    path = os.path.join(dest, _helper_name("_转换报告", env))
    skipped = data.get("skipped") or []
    blocked = data.get("blocked") or []
    unverified = data.get("unverified") or []
    lines = [
        "明文中转工具 v%s 转换报告" % VERSION,
        "生成时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        "输出目录：%s" % dest,
        "",
        "【本机加密环境】",
        "  " + env_text(env),
        "  明文复核：%s（裁判：%s）"
        % ("已执行" if data.get("browserChecked") else "未执行",
           "、".join(data.get("readers") or []) or "-"),
        "",
        "【结果】",
        "  成功转明文：%d" % data.get("okCount", 0),
        "  跳过（源文件解不开等）：%d" % len(skipped),
        "  浏览器仍读不到明文：%d" % len(blocked),
        "  未能校验：%d" % len(unverified),
        "  合计发现文件：%d" % (data.get("okCount", 0) + len(skipped)),
        "",
    ]

    # v1.3.4：没全部转出来时，先说清「卡在哪一步、谁在拦、下一步找谁」
    if skipped or blocked or unverified:
        counts = _kind_counts(skipped, "read_blocked")
        if unverified:
            counts["verify_unverified"] = len(unverified)
        lines.append("【拦截点分析】")
        lines.append("  读取程序：%s" % _reader_label())
        for kind, title, why, todo in SKIP_KINDS:
            n = counts.get(kind, 0)
            if not n:
                continue
            extra = ""
            if kind == "read_blocked":
                names = [x.get("file", "") for x in skipped
                         if isinstance(x, dict) and (x.get("kind") or "read_blocked") == "read_blocked"]
                names = [x for x in names if x][:3]
                if names:
                    extra = "（如：%s%s）" % ("、".join(names),
                                              " 等" if n > len(names) else "")
            lines.append("  %s：%d 个%s" % (title, n, extra))
            lines.append("      %s" % why)
            lines.append("      怎么办：%s" % todo)
        if counts.get("verify_unverified"):
            lines.append("  校验阶段 · 没能复核：%d 个" % counts["verify_unverified"])
            lines.append("      裁判进程不可用或整批超时，这些文件不能算「已确认明文」。")
            lines.append("      怎么办：装 Chrome/Edge 后重跑，或把输出拿到另一台电脑复核。")
        lines.append("  合计没转出：%d 个（成功 %d 个）"
                     % (len(skipped) + len(blocked),
                        data.get("okCount", 0)))
        lines.append("")

    full = None
    if skipped:
        why = {}
        for r in skipped:
            k = (r.get("error") if isinstance(r, dict) else str(r)) or "未知"
            why[k] = why.get(k, 0) + 1
        lines.append("【跳过原因汇总】")
        for k, n in sorted(why.items(), key=lambda kv: -kv[1]):
            lines.append("  %d 个 — %s" % (n, k))
        lines.append("")
        # 报告里只放前 200 条，完整清单单独落一份，保证用户能逐个人工补
        full = os.path.join(dest, _helper_name("_跳过清单", env))
        try:
            with open(_lp(full), "w", encoding="utf-8") as fh:
                fh.write("以下 %d 个文件没有转出明文（v%s）\n" % (len(skipped), VERSION))
                fh.write("处理办法：改用能解密的 Python 重跑，或让 IT 放行本工具\n\n")
                fh.write("拦截点：%s\n" % _cause_summary(skipped))
                fh.write("读取程序：%s\n\n" % _reader_label())
                for r in skipped:
                    if isinstance(r, dict):
                        fh.write("%s\t%s\n" % (r.get("file", ""), r.get("error", "")))
                    else:
                        fh.write("%s\n" % r)
        except OSError:
            full = None

    for title, rows in (("跳过的文件", skipped), ("仍不是明文的文件", blocked),
                        ("未能校验的文件", unverified)):
        if not rows:
            continue
        lines.append("【%s】" % title)
        for r in rows[:200]:
            if isinstance(r, dict):
                lines.append("  %s — %s" % (r.get("file", ""), r.get("error", "")))
            else:
                lines.append("  %s" % r)
        if len(rows) > 200:
            lines.append("  …… 其余 %d 个略（完整清单见 %s）"
                         % (len(rows) - 200, full or "报告同目录"))
        lines.append("")

    if data.get("ok"):
        verdict = "全部文件均为明文，可以放心上传 / 交给 AI。"
    elif data.get("okCount"):
        missing = len(skipped) + len(blocked)
        if missing:
            verdict = ("部分完成：有 %d 个文件没转出来，这份副本不完整，别当完整仓库用。"
                       "处理办法：改用能解密的 Python 重跑（见跳过清单），"
                       "或让 IT 把本工具加进白名单。" % missing)
        else:
            verdict = ("转换完成，但有 %d 个文件没能复核（裁判不可用或整批超时）；"
                       "建议装 Chrome/Edge 后重跑一次复核，确认全是明文再上传。"
                       % len(unverified))
    else:
        verdict = ("一个文件都没转出来：当前程序读不了加密文件，"
                   "请改用能解密的 Python 重跑（双击「启动明文中转工具.cmd」）。")
    lines.append("结论：" + verdict)
    try:
        with open(_lp(path), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        return None
    return path


# ---------------- 界面构件 ----------------
def make_card(parent):
    return tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)


def make_step(parent, num, title, desc, color=ACCENT):
    card = make_card(parent)
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", padx=16, pady=14)
    badge = tk.Label(row, text=num, bg=color, fg="#ffffff", font=(FONT, 10, "bold"), width=2, pady=2)
    badge.pack(side="left", anchor="n")
    col = tk.Frame(row, bg=CARD)
    col.pack(side="left", fill="x", expand=True, padx=(12, 0))
    tk.Label(col, text=title, bg=CARD, fg=INK, font=(FONT, 12, "bold")).pack(anchor="w")
    if desc:
        tk.Label(col, text=desc, bg=CARD, fg=MUTED, font=(FONT, 9)).pack(anchor="w", pady=(2, 8))
    return card, col, badge


# ---------------- 主窗口 ----------------
def _clean_stale_cache():
    """启动时清掉本目录的 __pycache__。

    历史教训：核心逻辑曾放在 plaintext_core.py，那个 .py 被加密后 import 会
    静默命中过期的 .pyc，改了代码也不生效。每次启动清一次，省得踩同一个坑。
    """
    cache_dir = os.path.join(TOOLS, "__pycache__")
    if os.path.isdir(cache_dir):
        shutil.rmtree(cache_dir, ignore_errors=True)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        _clean_stale_cache()
        self.title("明文中转工具 v" + VERSION)
        try:
            dpi = self.winfo_fpixels("1i")
            self.tk.call("tk", "scaling", dpi / 72.0)
            self.s = max(1.0, dpi / 96.0)
        except Exception:
            self.s = 1.0
        # 高度按屏幕自适应：小屏笔记本不被裁掉，大屏给足空间露出「转换结果」
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w = min(int(1000 * self.s), max(800, sw - 40))
        h = min(int(970 * self.s), max(640, sh - 100))
        self.geometry(f"{w}x{h}")
        self.minsize(min(int(920 * self.s), w), min(int(720 * self.s), h))
        self.configure(bg=BG)

        self.status = tk.StringVar(value="选择上面的模式开始")
        self.log_open = False

        self._styles()
        self._layout()
        self._center()
        self.after(700, self._auto_probe)
        self.after(1200, self._resume_from_args)

    def _resume_from_args(self):
        """v1.4.1：exe 自动切换成 Python 重启后，接着刚才的操作继续跑。

        之前自动委派只是「重开一次窗口」，用户得重新选目录、重新点开始，
        看起来像什么都没发生。这里把 --resume-build / --resume-upload 读出来，
        选中对应的标签页并自动重跑。
        """
        argv = list(sys.argv[1:])

        def _val(flag):
            if flag in argv:
                i = argv.index(flag)
                if i + 1 < len(argv):
                    return argv[i + 1]
            return ""

        repo = _val("--resume-build")
        if repo and os.path.isdir(repo):
            try:
                self.nb.select(self.workspace)
                self.workspace.set_repo(repo)
                self.after(300, lambda: self.workspace.build(auto=True))
            except Exception:
                pass
            return
        src = _val("--resume-upload")
        if src and (os.path.isdir(src) or _val("--resume-file")):
            try:
                self.nb.select(self.upload)
                self.upload.set_source(src, _val("--resume-file"), auto_start=True)
            except Exception:
                pass

    def _styles(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        st.configure("TNotebook.Tab", font=(FONT, 10), padding=(20, 9),
                     background="#dfe6ef", foreground=MUTED, borderwidth=0)
        st.map("TNotebook.Tab",
               background=[("selected", CARD)],
               foreground=[("selected", ACCENT)])
        st.configure("Primary.TButton", font=(FONT, 11, "bold"), padding=(22, 12),
                     background=ACCENT, foreground="#ffffff", borderwidth=0)
        st.map("Primary.TButton",
               background=[("disabled", "#a9c2f2"), ("pressed", ACCENT_DARK), ("active", ACCENT_DARK)],
               foreground=[("disabled", "#f1f5f9")])
        st.configure("Ghost.TButton", font=(FONT, 9), padding=(12, 7),
                     background="#ffffff", foreground="#334155", borderwidth=1)
        st.map("Ghost.TButton",
               background=[("disabled", "#ffffff"), ("active", "#f1f5f9")],
               foreground=[("disabled", "#cbd5e1"), ("active", INK)])
        st.configure("Bar.Horizontal.TProgressbar", troughcolor="#e2e8f0", background=ACCENT,
                     bordercolor="#e2e8f0", lightcolor=ACCENT, darkcolor=ACCENT, thickness=6)
        st.configure("Treeview", font=(FONT, 9), rowheight=28, background="#ffffff",
                     fieldbackground="#ffffff", borderwidth=0)
        st.configure("Treeview.Heading", font=(FONT, 9, "bold"), background="#f8fafc", foreground=MUTED)

    def _layout(self):
        head = tk.Frame(self, bg="#0f172a", height=int(76 * self.s))
        head.pack(fill="x")
        head.pack_propagate(False)
        ttk.Button(head, text="环境诊断", style="Ghost.TButton",
                   command=self.diag).pack(side="right", padx=26, pady=18)
        tk.Label(head, text="明文中转工具", bg="#0f172a", fg="#ffffff",
                 font=(FONT, 15, "bold")).pack(anchor="w", padx=26, pady=(14, 0))
        tk.Label(head, text="绕过文档透明加密：给浏览器上传用，也给 AI 读代码用",
                 bg="#0f172a", fg="#94a3b8", font=(FONT, 9)).pack(anchor="w", padx=26)

        wrap = tk.Frame(self, bg=BG)
        wrap.pack(fill="both", expand=True, padx=22, pady=(12, 0))

        # 先占住底部：提示条 / 状态 / 日志。若在 Notebook 之后才 pack，
        # Notebook 的 expand 会吃光空间，这些控件永远不会显示（v1.3.x 的实际问题）。
        bottom = tk.Frame(wrap, bg=BG)
        bottom.pack(side="bottom", fill="x")
        self.notice_host = bottom

        nb = ttk.Notebook(wrap)
        nb.pack(fill="both", expand=True)
        self.nb = nb
        self.upload = UploadTab(nb, self)
        self.workspace = WorkspaceTab(nb, self)
        nb.add(self.upload, text="① 上传中转")
        nb.add(self.workspace, text="② AI 工作区")

        self.log_wrap = tk.Frame(bottom, bg=BG)
        self.log_wrap.pack(side="bottom", fill="x")
        self.log_btn = ttk.Button(self.log_wrap, text="查看运行日志 ▾", style="Ghost.TButton",
                                  command=self.toggle_log)
        self.log_btn.pack(anchor="w", pady=(0, 6))
        self.log_body = tk.Frame(self.log_wrap, bg="#0f172a")
        self.log_text = tk.Text(self.log_body, height=9, font=("Consolas", 9), bg="#0f172a",
                                fg="#cbd5e1", insertbackground="#cbd5e1", relief="flat", wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=8)
        self.log_text.configure(state="disabled")

        tk.Label(bottom, textvariable=self.status, bg=BG, fg=MUTED, font=(FONT, 9),
                 anchor="w").pack(side="bottom", fill="x", pady=(8, 8))

        # 非模态提示条：出错只说一次、就地说清，不再用模态框打断用户
        self.notice_bar = tk.Frame(bottom, bg="#fef3c7")
        self.notice_lbl = tk.Label(self.notice_bar, text="", bg="#fef3c7", fg="#92400e",
                                   justify="left", anchor="w",
                                   wraplength=int(880 * self.s), font=(FONT, 9))
        self.notice_lbl.pack(side="left", fill="x", expand=True, padx=12, pady=8)
        ttk.Button(self.notice_bar, text="详情", style="Ghost.TButton",
                   command=self.show_log).pack(side="right", padx=(0, 6))
        ttk.Button(self.notice_bar, text="✕", style="Ghost.TButton",
                   command=self.notice_hide).pack(side="right", padx=(0, 6))

    def _center(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        self.geometry(f"+{(self.winfo_screenwidth() - w) // 2}+{max(0, (self.winfo_screenheight() - h) // 5)}")

    def diag(self):
        """环境诊断：当前程序能不能解密、哪些扩展名受控、有没有可用的 Python。

        「能不能解密」这一步要用户挑一个加密文件 —— 这是唯一能区分
        「文件没加密」和「程序没被加密客户端放行」的办法。
        """
        env = probe_env(force=True)
        lines = ["明文中转工具 v%s 诊断" % VERSION,
                 "时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
                 "运行方式：%s" % ("打包 exe" if getattr(sys, "frozen", False) else "Python 脚本"),
                 "浏览器：%s" % (_find_chrome() or "未找到"),
                 env_text(env),
                 "可用 Python：%s" % (find_python() or "未找到")]
        f = filedialog.askopenfilename(title="选一个加密文件，测试当前程序能不能解密（可取消）")
        if f:
            try:
                with open(_lp(f), "rb") as fh:
                    py = fh.read(16)
            except OSError as exc:
                py = None
                lines.append("读取失败：%s" % exc)
            bh = _truth_heads([f], wait_seconds=60).get(f)
            lines.append("文件：%s" % f)
            lines.append("本程序读到：%s（%s）" % (_cli_tag(py), py.hex() if py else "-"))
            lines.append("浏览器读到：%s（%s）" % (_cli_tag(bh), bh.hex() if bh else "-"))
            if py and py.startswith(TSD_HEADER):
                lines.append("结论：当前程序读不到明文 —— 它没被加密客户端放行，"
                             "请改用 Python 版或让 IT 加白名单。")
            elif py and bh and bh.startswith(TSD_HEADER):
                lines.append("结论：当前程序可以解密这个文件，转换没问题。")
            else:
                lines.append("结论：这个文件在磁盘上不是密文，无法据此判断；"
                             "换一个加密文件再测一次。")
        text = "\n".join(lines)
        path = _cli_dump(lines, "明文中转工具-诊断", env)
        self.notice("warn" if "读不到明文" in text else "ok",
                    "环境诊断完成" + ("（报告：%s）" % path if path else ""),
                    [x for x in lines
                     if x.startswith(("运行方式", "浏览器", "加密环境", "结论"))])

    # 共享
    def set_status(self, text):
        self.status.set(text)

    def log(self, text):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def toggle_log(self):
        if self.log_open:
            self.log_body.pack_forget()
            self.log_btn.configure(text="查看运行日志 ▾")
        else:
            self.log_body.pack(fill="x")
            self.log_btn.configure(text="收起日志 ▴")
        self.log_open = not self.log_open

    def show_log(self):
        if not self.log_open:
            self.toggle_log()

    def notice_hide(self):
        self.notice_bar.pack_forget()

    def notice(self, kind, title, lines=()):
        """非模态提示条：kind = bad / warn / ok；详情自动写进日志。"""
        palette = {"bad": ("#fee2e2", "#991b1b"),
                   "warn": ("#fef3c7", "#92400e"),
                   "ok": ("#dcfce7", "#166534")}
        bg, fg = palette.get(kind, palette["warn"])
        body = [str(x) for x in lines if str(x).strip()]
        self.notice_bar.configure(bg=bg)
        self.notice_lbl.configure(
            bg=bg, fg=fg,
            text=title + (("\n" + "\n".join(body[:4])) if body else ""))
        self.notice_bar.pack(fill="x", pady=(6, 0))
        self.log("[%s] %s" % (kind.upper(), title))
        for line in body:
            self.log("  " + line)

    def _auto_probe(self):
        """启动后台探测本机加密环境：能用就直接用，不能用就一次性说清。"""
        def work():
            try:
                env = probe_env(force=False)
            except Exception:
                return
            try:
                self.after(0, lambda: self._env_ready(env))
            except Exception:
                pass

        threading.Thread(target=work, daemon=True).start()

    def _env_ready(self, env):
        if env.get("fallback"):
            self.set_status("环境：未探测到加密环境（没有 Chrome/Edge），按内置清单工作")
            return
        controlled = env.get("controlled") or []
        readers = "、".join(env.get("readers") or []) or "无"
        self.set_status("环境就绪：受控扩展名 %d 个（%s）· 裁判 %s"
                        % (len(controlled), "、".join(controlled) or "无", readers))

    def copy(self, text, hint="已复制"):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status(f"{hint}：{text}")


def _preview(names, limit=8):
    """对话框里只列前几个文件名，避免弹出一屏乱码。"""
    names = [n for n in names if n]
    out = "  " + "\n  ".join(names[:limit])
    if len(names) > limit:
        out += "\n  …… 其余 %d 个略" % (len(names) - limit)
    return out or "  （无）"


def make_table(parent, cols, height=7):
    wrap = tk.Frame(parent, bg=CARD)
    tree = ttk.Treeview(wrap, columns=[c[0] for c in cols], show="headings", height=height)
    for key, title, width, anchor, stretch in cols:
        tree.heading(key, text=title)
        tree.column(key, anchor=anchor, width=width, stretch=stretch)
    vs = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vs.set)
    tree.pack(side="left", fill="both", expand=True)
    vs.pack(side="left", fill="y")
    tree.tag_configure("ok", foreground=OK)
    tree.tag_configure("bad", foreground=BAD)
    tree.tag_configure("muted", foreground=MUTED)
    empty = tk.Label(wrap, text="暂无内容", bg="#ffffff", fg="#94a3b8", font=(FONT, 9))
    empty.place(relx=0.5, rely=0.45, anchor="center")
    return wrap, tree, empty


class ProgMixin:
    """确定性进度条：已处理 / 总数 / 百分比 / 还剩多少。"""

    def _make_prog(self, parent):
        self.bar = ttk.Progressbar(parent, mode="determinate", maximum=100, value=0,
                                   style="Bar.Horizontal.TProgressbar")
        self.prog_txt = tk.StringVar(value="")
        self.prog_lbl = tk.Label(parent, textvariable=self.prog_txt, bg=CARD, fg=MUTED,
                                 font=(FONT, 9), anchor="w")

    def prog_show(self, text="准备中…"):
        self.bar.configure(maximum=100, value=0)
        self.prog_txt.set(text)
        if not self.bar.winfo_ismapped():
            self.bar.pack(fill="x", pady=(12, 0))
        if not self.prog_lbl.winfo_ismapped():
            self.prog_lbl.pack(fill="x", pady=(4, 0))

    def prog_hide(self):
        try:
            self.bar.pack_forget()
            self.prog_lbl.pack_forget()
        except Exception:
            pass
        self.prog_txt.set("")

    def prog_set(self, done, total, phase="转换"):
        if not total:
            return
        self.bar.configure(maximum=total, value=done)
        self.prog_txt.set("%s：%d / %d（%.1f%%）· 还剩 %d 个"
                          % (phase, done, total, done * 100.0 / total, total - done))

    def prog_text(self, text):
        self.prog_txt.set(text)

    def prog_cb(self, phase):
        """给后台线程用的回调：节流后再回主线程刷新界面。"""
        last = [0]

        def cb(done, total):
            if done == total or done <= 20 or done - last[0] >= 20:
                last[0] = done
                self.after(0, self.prog_set, done, total, phase)
        return cb


# ---------------- 模式一：上传中转 ----------------
class UploadTab(ProgMixin, tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.src = ""
        self.src_file = ""
        self.name = tk.StringVar()
        self.path_txt = tk.StringVar(value="尚未生成")
        self.count_txt = tk.StringVar(value="未选择文件夹")
        self.busy = False

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=16)

        c1, col1, _ = make_step(body, "1", "选择要上传的文件夹", "支持加密目录，转换后得到明文副本")
        c1.pack(fill="x")
        tk.Label(col1, textvariable=self.count_txt, bg=CARD, fg=MUTED, font=(FONT, 9)).pack(anchor="w")
        btn_row = tk.Frame(col1, bg=CARD)
        btn_row.pack(anchor="w", pady=(8, 0))
        self.btn_pick = ttk.Button(btn_row, text="浏览文件夹…", style="Primary.TButton",
                                   command=self.pick)
        self.btn_pick.pack(side="left")
        self.btn_pick_file = ttk.Button(btn_row, text="选择文件…", style="Ghost.TButton",
                                        command=self.pick_file)
        self.btn_pick_file.pack(side="left", padx=(8, 0))
        self.src_label = tk.Label(col1, text="", bg=CARD, fg=INK, font=("Consolas", 9),
                                  anchor="w", justify="left", wraplength=int(640 * app.s))

        c2, col2, _ = make_step(body, "2", "开始转换", "生成未加密副本，并逐个校验哈希与文件头")
        c2.pack(fill="x", pady=(12, 0))
        act = tk.Frame(col2, bg=CARD)
        act.pack(fill="x")
        self.btn_run = ttk.Button(act, text="开始转换", style="Primary.TButton",
                                  command=self.start, state="disabled")
        self.btn_run.pack(side="left")
        ttk.Entry(act, textvariable=self.name, width=18).pack(side="left", padx=(12, 6))
        tk.Label(act, text="中转目录名", bg=CARD, fg=MUTED, font=(FONT, 9)).pack(side="left")
        self._make_prog(col2)

        c3, col3, self.badge3 = make_step(body, "3", "上传到平台",
                                          "在平台的文件选择框里按 Ctrl+L，粘贴下面的路径", "#cbd5e1")
        c3.pack(fill="x", pady=(12, 0))
        tk.Label(col3, textvariable=self.path_txt, bg="#f8fafc", fg=ACCENT, font=("Consolas", 9),
                 anchor="w", justify="left", wraplength=int(640 * app.s),
                 padx=8, pady=6).pack(fill="x", pady=(0, 8))
        act3 = tk.Frame(col3, bg=CARD)
        act3.pack(fill="x")
        self.btn_copy = ttk.Button(act3, text="复制路径", style="Ghost.TButton",
                                   command=lambda: app.copy(self.path_txt.get()), state="disabled")
        self.btn_copy.pack(side="left")
        self.btn_open = ttk.Button(act3, text="打开目录", style="Ghost.TButton",
                                   command=self.open_dest, state="disabled")
        self.btn_open.pack(side="left", padx=(8, 0))
        self.btn_clean = ttk.Button(act3, text="清理副本", style="Ghost.TButton",
                                    command=self.clean, state="disabled")
        self.btn_clean.pack(side="left", padx=(8, 0))

        c4 = make_card(body)
        c4.pack(fill="both", expand=True, pady=(12, 0))
        inner = tk.Frame(c4, bg=CARD)
        inner.pack(fill="both", expand=True, padx=12, pady=(10, 12))
        tk.Label(inner, text="转换结果", bg=CARD, fg=INK, font=(FONT, 10, "bold")).pack(anchor="w", pady=(0, 6))
        tw, self.tree, self.empty = make_table(inner, [
            ("file", "文件", 540, "w", True),
            ("size", "大小", 110, "e", False),
            ("state", "状态", 160, "center", False)])
        tw.pack(fill="both", expand=True)

    def _apply_source(self, d, src_file=""):
        if src_file:
            self.src_file = os.path.normpath(src_file)
            self.src = os.path.dirname(self.src_file)
            base = os.path.splitext(os.path.basename(self.src_file))[0]
            self.name.set(base + "_明文")
            self.src_label.configure(text=self.src_file)
        else:
            self.src_file = ""
            self.src = os.path.normpath(d)
            self.name.set(os.path.basename(self.src))
            self.src_label.configure(text=self.src)
        if not self.src_label.winfo_ismapped():
            self.src_label.pack(fill="x", pady=(8, 0))
        self.btn_run.configure(state="normal")

    def set_source(self, src, src_file="", auto_start=False):
        """选中源目录（或单个文件）；auto_start 给换 Python 重启后续跑用。"""
        if src_file:
            if not os.path.isfile(src_file):
                return
        elif not src or not os.path.isdir(src):
            return
        self._apply_source(src, src_file)
        if src_file:
            try:
                size = os.path.getsize(src_file)
            except OSError:
                size = 0
            self.count_txt.set("单个文件 · %s" % human_size(size))
            self.app.set_status("已选择文件，点「开始转换」")
        else:
            self.count_txt.set("正在统计…")
            self.app.set_status("文件夹已选择，点「开始转换」")
            threading.Thread(target=self._scan, daemon=True).start()
        if auto_start:
            self.after(300, self.start)

    def pick_file(self):
        f = filedialog.askopenfilename(title="选择要转换的单个文件（例如加密的 PDF）")
        if f:
            self.set_source(os.path.dirname(f), f)

    def pick(self):
        d = filedialog.askdirectory(title="选择要上传的文件夹")
        if d:
            self.set_source(d)

    def _scan(self):
        n, total, skipped = scan_tree(self.src)
        text = f"{n} 个文件 · {human_size(total)}"
        if skipped:
            text += f"（已跳过 {len(skipped)} 个依赖/构建目录）"
        self.after(0, lambda: self.count_txt.set(text))

    def start(self):
        if self.busy or not self.src:
            return
        name = (self.name.get() or os.path.basename(self.src)).strip()
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.busy = True
        self.btn_pick.configure(state="disabled")
        try:
            self.btn_pick_file.configure(state="disabled")
        except AttributeError:
            pass
        self.btn_run.configure(state="disabled")
        self.app.set_status("正在转换，请稍候…")
        self.prog_show("准备中…")
        threading.Thread(target=self._work, args=(self.src, name), daemon=True).start()

    def _work(self, src, name):
        src_file = self.src_file
        report = os.path.join(TEMP, "_upload_report.json")
        if os.path.exists(report):
            try:
                os.remove(report)
            except OSError:
                pass
        dest = os.path.join(UPLOAD_ROOT, name)
        manifest = os.path.join(TEMP, "_manifest_%s.json" % name)
        try:
            os.makedirs(UPLOAD_ROOT, exist_ok=True)
            if os.path.isdir(dest):
                shutil.rmtree(dest, ignore_errors=True)
            self.after(0, self.app.log, "源目录 : " + src)
            self.after(0, self.app.log, "中转目录: " + dest)
            log = lambda l: self.after(0, self.app.log, l)
            self.after(0, self.prog_text, "正在探测本机加密环境…")
            env = probe_env(on_line=log)
            if src_file:
                result = stage_one(src_file, dest, on_line=log, env=env)
                self.after(0, self.app.log, "单个文件: " + src_file)
            else:
                result = stage(src, dest, on_line=log, env=env,
                               on_progress=self.prog_cb("转换"))
                _report_skipped_dirs(self, result)

            if not result["items"] and not result["skipped"]:
                raise RuntimeError("这个目录里没有可转换的文件（依赖/缓存目录会被跳过）")

            # 非白名单进程视角全量校验 + 自愈。分批跑，避免「看起来校验过其实超时」。
            vres = verify_and_rescue(dest, result["items"], env=env, on_line=log,
                                     on_progress=self.prog_cb("明文复核"))
            if not vres["checked"]:
                self.after(0, self.app.log,
                           "提示：明文复核没能执行（没有可用的裁判进程或整批超时），"
                           "本次结果不能算「已确认明文」。")
            bad, rows = _check_plain(dest, result["items"], env)

            with open(manifest, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=1)

            blocked = vres["blocked"]
            total_bad = bad + len(blocked)
            ok_count = len(rows) - bad
            data = {"ok": (total_bad == 0 and not result["skipped"]
                           and not vres["unverified"] and vres["checked"]),
                    "total": len(rows),
                    "failed": total_bad,
                    "bad": bad,
                    "okCount": ok_count,
                    "browserChecked": vres["checked"],
                    "rescued": vres["rescued"],
                    "skippedCount": len(result["skipped"]),
                    "items": [{"rel": r, "sizeKB": (s or 0) / 1024.0,
                               "ok": w == "OK", "why": w} for r, s, w in rows],
                    "rows": [{"rel": r, "size": s, "why": w} for r, s, w in rows],
                    "skipped": [{"file": x["file"], "error": x["error"],
                                 "kind": x.get("kind") or "read_blocked"}
                                for x in result["skipped"]],
                    "blocked": blocked,
                    "unverified": vres["unverified"],
                    "dest": dest}
            data["report"] = write_report(dest, data, env)
            with open(report, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)

            for rel, size, why in rows:
                if why != "OK":
                    self.after(0, self.app.log,
                               "%-40s %8.1fKB  %s" % (rel, (size or 0) / 1024.0, why))
            self.after(0, self.app.log,
                       "完成：%d 个文件已转明文，%d 个跳过，%d 个失败，%d 个未校验"
                       % (ok_count, len(result["skipped"]), total_bad,
                          len(vres["unverified"])))
            if blocked:
                self.after(0, self.app.log,
                           "以下文件连浏览器都读不到明文（源文件在本机解不开）："
                           + "、".join(blocked[:20]))
        except SourceUnreadable as e:
            self.after(0, self._unreadable, str(e), e.detail, e.paths)
            return
        except Exception as e:
            self.after(0, self._fail, f"转换失败：{e}")
            return
        self.after(0, self._done, data)

    def _reset(self):
        self.busy = False
        self.prog_hide()
        self.btn_pick.configure(state="normal")
        try:
            self.btn_pick_file.configure(state="normal")
        except AttributeError:
            pass
        self.btn_run.configure(state="normal")

    def _fail(self, msg):
        self._reset()
        self.app.set_status(msg)
        self.app.notice("bad", msg)

    def _unreadable(self, msg, detail, paths=None):
        """源文件读出来是密文：这是「用错进程」而不是「文件坏了」。

        v1.4.0：不再弹「要不要换 Python」——直接自动挑一个能解密的 Python 重启；
        挑不到就地把原因和下一步显示在提示条里，不打断用户。
        """
        self._reset()
        steps = ["拦截点：读取阶段 —— 加密驱动把密文交给了程序，内容根本没被读进来。",
                 "读取程序：%s" % _reader_label(),
                 "抽样的问题文件：%s" % detail]
        if "--delegated" in sys.argv:
            steps.append("已经自动换过一次 Python 仍然解不开：这台电脑连 python.exe 都没被放行，"
                         "需要让 IT 把本工具加入加密客户端白名单。")
            self.app.set_status("✘ 源文件解不开：本机连 Python 都没被放行")
            self.app.notice("bad", "转换已中止：加密客户端没有放行本工具", steps)
            return
        child = None
        if self.src_file:
            child = ["--resume-upload", self.src, "--resume-file", self.src_file]
        elif self.src:
            child = ["--resume-upload", self.src]
        ok, note = delegate_to_python(paths, child)
        if ok:
            self.app.set_status("已自动换成能解密的 Python，正在重启工具…")
            self.app.log(note)
            self.after(900, self.app.destroy)
            return
        steps.append("自动改用 Python 失败：%s" % note)
        steps.append("下一步：双击「启动明文中转工具.cmd」用自带 python 打开，"
                     "或让 IT 把本工具加进加密客户端白名单。")
        self.app.set_status("✘ 源文件解不开，且本机没有能解密的 Python")
        self.app.notice("bad", "转换已中止：加密客户端没有放行本工具", steps)

    def _done(self, data):
        self._reset()
        self.empty.place_forget()
        for it in data.get("items") or []:
            ok = bool(it.get("ok"))
            size = it.get("sizeKB", 0)
            self.tree.insert("", "end",
                             values=(it.get("rel", ""),
                                     f"{size:.1f} KB" if isinstance(size, (int, float)) else size,
                                     "明文 OK" if ok else (it.get("why") or "失败")),
                             tags=("ok" if ok else "bad",))
        dest = data.get("dest") or ""
        self.path_txt.set(dest)
        total = data.get("total", 0)
        failed = data.get("failed", 0)
        skipped = data.get("skippedCount", 0) or 0

        for item in data.get("skipped") or []:
            self.tree.insert("", "end",
                             values=(item.get("file", ""), "-",
                                     "跳过：%s" % (item.get("error") or "")),
                             tags=("bad",))

        blocked = data.get("blocked") or []
        unverified = data.get("unverified") or []
        rep_path = data.get("report") or ""
        tail = ("\n\n完整清单见报告：\n%s" % rep_path) if rep_path else ""

        if not data.get("ok"):
            # 任何「跳过 / 仍不是明文 / 没能校验」都必须当成失败：丢一个 .cpp 就够呛
            self.badge3.configure(bg=BAD)
            self.app.set_status("✘ 转换未全部通过，先别上传")
            for b in (self.btn_open, self.btn_clean):
                b.configure(state="normal")
            parts = []
            if skipped:
                parts.append("有 %d 个文件被跳过（多半是源文件在本机解不开）：\n%s"
                             % (skipped, _preview([x.get("file", "") for x in
                                                  (data.get("skipped") or [])])))
            if failed:
                parts.append("有 %d 个文件没通过校验（裁判读到的不是明文）：\n%s"
                             % (failed, _preview(blocked)))
            if unverified:
                parts.append("有 %d 个文件没能通过明文复核（裁判不可用或整批超时）。"
                             % len(unverified))
            if not data.get("browserChecked"):
                parts.append("本次没有做明文复核，不能确认这些副本对上传平台是明文。")
            parts.insert(0, "拦截点：%s" % _cause_summary(
                data.get("skipped") or [], blocked, unverified))
            self.app.notice("bad",
                            "转换未全部通过：%d 个文件没转成明文"
                            % (skipped + failed + len(unverified)), parts)
            if rep_path:
                self.app.log("完整清单：%s" % rep_path)
        else:
            self.badge3.configure(bg=OK)
            for b in (self.btn_copy, self.btn_open, self.btn_clean):
                b.configure(state="normal")
            self.app.copy(dest, hint=f"✔ {total} 个文件已转明文并逐个通过明文复核")

    def open_dest(self):
        p = self.path_txt.get()
        if p and os.path.isdir(p):
            os.startfile(p)

    def clean(self):
        """删除中转目录和明文副本。

        纯 Python 实现，不依赖 PowerShell 脚本——这样任何人只装 Python 就能用。
        删除前校验目标必须在中转根目录之下，避免路径被改后误删别处。
        """
        p = self.path_txt.get()
        if not p or p == "尚未生成":
            return
        target = os.path.abspath(p)
        root = os.path.abspath(UPLOAD_ROOT)
        # 安全边界：只允许删除 UPLOAD_ROOT 里面的目录
        if not (target.lower() == root.lower()
                or target.lower().startswith(root.lower() + os.sep)):
            self.app.set_status("✘ 拒绝删除：目标不在中转目录内")
            self.app.notice("bad", "拒绝删除",
                            ["目标不在中转目录内，已取消：%s" % target,
                             "只允许删除 %s 下面的内容。" % root])
            return
        if not messagebox.askyesno("确认清理", f"删除中转目录和明文副本？\n{target}"):
            return
        self.app.set_status("正在清理…")
        try:
            if os.path.isdir(target):
                shutil.rmtree(_lp(target), ignore_errors=False)
        except Exception as exc:
            self.app.log(f"[清理失败] {exc}")
            self.app.set_status(f"清理失败：{exc}")
            self.app.notice("bad", "清理失败",
                            [str(exc),
                             "常见原因是文件被占用（浏览器上传面板、编辑器还开着这个目录）。",
                             "关掉占用它的程序再试。"])
            return
        if os.path.isdir(target):
            self.app.set_status("清理后目录仍存在，可能有文件被占用")
            self.app.notice("warn", "未能完全删除：目录仍存在",
                            [target, "可能有程序正占着里面的文件，关掉后再试。"])
            return
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.path_txt.set("尚未生成")
        self.badge3.configure(bg="#cbd5e1")
        for b in (self.btn_copy, self.btn_open, self.btn_clean):
            b.configure(state="disabled")
        self.app.set_status("✔ 已清理，明文副本已删除")
        self.app.log(f"[清理] {target}")


# ---------------- 模式二：AI 工作区 ----------------
class WorkspaceTab(ProgMixin, tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.repo = ""
        self.ws = ""
        self.busy = False
        self.diff = ([], [], [])

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=16)

        # 1 选仓库
        c1, col1, _ = make_step(body, "1", "选择 GitLab 拉下来的仓库目录",
                                "工作区会跳过 .git / 依赖目录，只把源码转成明文")
        c1.pack(fill="x")
        self.repo_info = tk.StringVar(value="未选择仓库")
        tk.Label(col1, textvariable=self.repo_info, bg=CARD, fg=MUTED,
                 font=(FONT, 9)).pack(anchor="w")
        self.btn_repo = ttk.Button(col1, text="浏览仓库…", style="Primary.TButton", command=self.pick_repo)
        self.btn_repo.pack(anchor="w", pady=(8, 0))
        self.repo_label = tk.Label(col1, text="", bg=CARD, fg=INK, font=("Consolas", 9),
                                   anchor="w", justify="left", wraplength=int(640 * app.s))

        # 2 生成工作区
        c2, col2, _ = make_step(body, "2", "生成 AI 可读的明文工作区",
                                "AI（Codex / Claude 等）可直接读写这个目录")
        c2.pack(fill="x", pady=(12, 0))
        act2 = tk.Frame(col2, bg=CARD)
        act2.pack(fill="x")
        self.btn_build = ttk.Button(act2, text="生成 / 刷新工作区", style="Primary.TButton",
                                    command=self.build, state="disabled")
        self.btn_build.pack(side="left")
        self._make_prog(col2)
        self.ws_txt = tk.StringVar(value="尚未生成")
        tk.Label(col2, textvariable=self.ws_txt, bg="#f8fafc", fg=ACCENT, font=("Consolas", 9),
                 anchor="w", justify="left", wraplength=int(640 * app.s),
                 padx=8, pady=6).pack(fill="x", pady=(10, 8))
        act2b = tk.Frame(col2, bg=CARD)
        act2b.pack(fill="x")
        self.btn_ws_open = ttk.Button(act2b, text="打开工作区", style="Ghost.TButton",
                                      command=self.open_ws, state="disabled")
        self.btn_ws_open.pack(side="left")
        self.btn_ws_copy = ttk.Button(act2b, text="复制路径", style="Ghost.TButton",
                                      command=lambda: app.copy(self.ws_txt.get()), state="disabled")
        self.btn_ws_copy.pack(side="left", padx=(8, 0))
        self.btn_prompt = ttk.Button(act2b, text="复制给 AI 的说明", style="Ghost.TButton",
                                     command=self.copy_prompt, state="disabled")
        self.btn_prompt.pack(side="left", padx=(8, 0))
        self.btn_clean_ws = ttk.Button(act2b, text="清除工作区", style="Ghost.TButton",
                                       command=self.clean_ws)
        self.btn_clean_ws.pack(side="left", padx=(8, 0))

        # 3 回写
        c3, col3, _ = make_step(body, "3", "AI 改完后回写仓库", "回写时加密客户端会自动把文件重新加密")
        c3.pack(fill="x", pady=(12, 0))
        act3 = tk.Frame(col3, bg=CARD)
        act3.pack(fill="x")
        self.btn_diff = ttk.Button(act3, text="检测变更", style="Ghost.TButton",
                                   command=self.diff_now, state="disabled")
        self.btn_diff.pack(side="left")
        self.btn_write = ttk.Button(act3, text="回写到仓库", style="Primary.TButton",
                                    command=self.writeback, state="disabled")
        self.btn_write.pack(side="left", padx=(8, 0))
        self.del_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(act3, text="同时删除仓库里已移除的文件", variable=self.del_var).pack(
            side="left", padx=(12, 0))
        self.diff_txt = tk.StringVar(value="尚未检测")
        tk.Label(col3, textvariable=self.diff_txt, bg=CARD, fg=MUTED, font=(FONT, 9)).pack(
            anchor="w", pady=(10, 0))

        c4 = make_card(body)
        c4.pack(fill="both", expand=True, pady=(12, 0))
        inner = tk.Frame(c4, bg=CARD)
        inner.pack(fill="both", expand=True, padx=12, pady=(10, 12))
        tk.Label(inner, text="变更清单", bg=CARD, fg=INK, font=(FONT, 10, "bold")).pack(anchor="w", pady=(0, 6))
        tw, self.tree, self.empty = make_table(inner, [
            ("file", "文件", 560, "w", True),
            ("kind", "变更", 140, "center", False)])
        tw.pack(fill="both", expand=True)
        # 启动后汇报 TEMP 里还留着哪些历史工作区（很多人不知道它们占着几百 MB）
        self.after(400, self._hint_workspaces)

    # -- 动作 --
    def pick_repo(self):
        d = filedialog.askdirectory(title="选择 GitLab 拉下来的仓库目录")
        if d:
            self.set_repo(d)

    def set_repo(self, d):
        if not d or not os.path.isdir(d):
            return
        self.repo = os.path.normpath(d)
        self.repo_label.configure(text=self.repo)
        if not self.repo_label.winfo_ismapped():
            self.repo_label.pack(fill="x", pady=(8, 0))
        self.repo_info.set("正在统计…")
        self.btn_build.configure(state="normal")
        self.ws = os.path.join(WORK_ROOT, os.path.basename(self.repo) or "workspace")
        self.app.set_status("仓库已选择，点「生成 / 刷新工作区」")
        threading.Thread(target=self._scan, daemon=True).start()

    def _scan(self):
        n, total, skipped = scan_tree(self.repo)
        text = f"{n} 个文件 · {human_size(total)}"
        if skipped:
            text += f"（已跳过 {len(skipped)} 个依赖/构建目录）"
        self.after(0, lambda: self.repo_info.set(text))

    def build(self, auto=False):
        if self.busy or not self.repo:
            return
        # v1.4.1：清理工作区后 self.ws 会被清空，这里每次重新按仓库名算出来，
        # 避免 ws 为空时把明文直接写进程序所在的安装目录。
        name = os.path.basename(self.repo) or "workspace"
        self.ws = os.path.join(WORK_ROOT, name)
        if os.path.isdir(self.ws) and os.listdir(self.ws) and not auto:
            if not messagebox.askyesno(
                    "覆盖工作区？",
                    "工作区已存在，重新生成会丢掉里面未回写的修改。\n\n"
                    f"{self.ws}\n\n确定继续？"):
                return
        self.busy = True
        self.btn_build.configure(state="disabled")
        self.btn_diff.configure(state="disabled")
        self.btn_write.configure(state="disabled")
        self.app.set_status("正在生成明文工作区…")
        self.prog_show("准备中…")
        threading.Thread(target=self._build_work, args=(self.repo, name, self.ws), daemon=True).start()

    def _build_work(self, repo, name, ws):
        repo_abs = os.path.abspath(repo)
        root_abs = os.path.abspath(WORK_ROOT)
        try:
            ws_abs = os.path.abspath(ws)
            inside = (os.path.normcase(ws_abs) != os.path.normcase(root_abs)
                      and os.path.commonpath([ws_abs, root_abs]) == root_abs)
        except ValueError:
            inside = False
        if not ws or not inside or os.path.normcase(ws_abs) == os.path.normcase(repo_abs):
            self.after(0, self._build_fail, "工作区路径无效，已阻止写入：%s" % ws)
            return
        report = os.path.join(TEMP, "_ws_report.json")
        if os.path.exists(report):
            try:
                os.remove(report)
            except OSError:
                pass
        manifest = os.path.join(TEMP, "_manifest_ws_%s.json" % name)
        try:
            os.makedirs(TEMP, exist_ok=True)
            if os.path.isdir(ws):
                shutil.rmtree(ws, ignore_errors=True)
            self.after(0, self.app.log, "仓库 : " + repo)
            self.after(0, self.app.log, "工作区: " + ws)
            log = lambda l: self.after(0, self.app.log, l)
            self.after(0, self.prog_text, "正在探测本机加密环境…")
            env = probe_env(on_line=log)
            result = stage(repo, ws, on_line=log, env=env,
                           on_progress=self.prog_cb("转换"))
            _report_skipped_dirs(self, result)

            # v1.2.1 的严重 bug：工作区模式以前完全没有明文复核，
            # 加密的副本会静默交给 AI，AI 读到的全是乱码。
            vres = verify_and_rescue(ws, result["items"], env=env, on_line=log,
                                     on_progress=self.prog_cb("明文复核"))
            if not vres["checked"]:
                self.after(0, self.app.log,
                           "提示：明文复核没能执行（没有可用的裁判进程或整批超时），"
                           "本次结果不能算「已确认明文」。")
            # 自愈可能改了副本名，映射必须在校验之后写
            save_mapping(ws, result["items"], env)   # 回写时靠它还原原始文件名
            result["repo"] = repo                   # 记下来源仓库：清理时比对必须用它
            with open(manifest, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=1)

            bad, rows = _check_plain(ws, result["items"], env)
            blocked = vres["blocked"]
            data = {"ok": (bad == 0 and not blocked and not result["skipped"]
                           and not vres["unverified"] and vres["checked"]),
                    "total": len(rows), "failed": bad + len(blocked),
                    "okCount": len(rows) - bad,
                    "browserChecked": vres["checked"],
                    "rescued": vres["rescued"],
                    "skippedCount": len(result["skipped"]),
                    "rows": [{"rel": r, "size": s, "why": w} for r, s, w in rows],
                    "skipped": [{"file": x["file"], "error": x["error"],
                                 "kind": x.get("kind") or "read_blocked"}
                                for x in result["skipped"]],
                    "blocked": blocked,
                    "unverified": vres["unverified"],
                    "dest": ws}
            data["report"] = write_report(ws, data, env)
            for rel, size, why in rows:
                if why != "OK":
                    self.after(0, self.app.log,
                               "%-40s %8.1fKB  %s" % (rel, (size or 0) / 1024.0, why))
        except SourceUnreadable as e:
            self.after(0, self._build_unreadable, str(e), e.detail, e.paths)
            return
        except Exception as e:
            self.after(0, self._build_fail, f"生成失败：{e}")
            return
        self.after(0, self._build_done, data)

    def _build_reset(self):
        self.busy = False
        self.prog_hide()
        self.btn_build.configure(state="normal")

    def _build_fail(self, msg):
        self._build_reset()
        self.app.set_status(msg)
        self.app.notice("bad", msg)

    def _build_unreadable(self, msg, detail, paths=None):
        self._build_reset()
        steps = ["拦截点：读取阶段 —— 加密驱动把密文交给了程序，内容根本没被读进来。",
                 "读取程序：%s" % _reader_label(),
                 "抽样的问题文件：%s" % detail]
        if "--delegated" in sys.argv:
            steps.append("已经自动换过一次 Python 仍然解不开：这台电脑连 python.exe 都没被放行，"
                         "需要让 IT 把本工具加入加密客户端白名单。")
            self.app.set_status("✘ 源文件解不开：本机连 Python 都没被放行")
            self.app.notice("bad", "工作区未生成：加密客户端没有放行本工具", steps)
            return
        child = ["--resume-build", self.repo] if self.repo else None
        ok, note = delegate_to_python(paths, child)
        if ok:
            self.app.set_status("已自动换成能解密的 Python，正在重启工具…")
            self.app.log(note)
            self.after(900, self.app.destroy)
            return
        steps.append("自动改用 Python 失败：%s" % note)
        steps.append("下一步：双击「启动明文中转工具.cmd」用自带 python 打开，"
                     "或让 IT 把本工具加进加密客户端白名单。")
        self.app.set_status("✘ 源文件解不开，且本机没有能解密的 Python")
        self.app.notice("bad", "工作区未生成：加密客户端没有放行本工具", steps)

    def _build_done(self, data):
        self._build_reset()
        total = data.get("total", 0)
        if not data.get("ok"):
            skipped = data.get("skipped") or []
            blocked = data.get("blocked") or []
            unverified = data.get("unverified") or []
            rep_path = data.get("report") or ""
            parts = []
            if skipped:
                parts.append("有 %d 个文件被跳过（多半是源文件在本机解不开）：\n%s"
                             % (len(skipped), _preview([x.get("file", "") for x in skipped])))
            if blocked:
                parts.append("有 %d 个文件裁判读到的不是明文：\n%s"
                             % (len(blocked), _preview(blocked)))
            if unverified:
                parts.append("有 %d 个文件没能通过明文复核。" % len(unverified))
            if not data.get("browserChecked"):
                parts.append("本次没有做明文复核，不能确认工作区里的文件是明文。")
            parts.insert(0, "拦截点：%s" % _cause_summary(
                skipped, blocked, unverified))
            self.app.set_status("✘ 工作区未通过校验，先别交给 AI")
            self.app.notice("bad",
                            "工作区未通过校验：%d 个文件有问题"
                            % (len(skipped) + len(blocked) + len(unverified)), parts)
            if rep_path:
                self.app.log("完整清单：%s" % rep_path)
            return
        self.ws = data.get("dest") or self.ws
        self.ws_txt.set(self.ws)
        for b in (self.btn_ws_open, self.btn_ws_copy, self.btn_prompt,
                  self.btn_clean_ws, self.btn_diff):
            b.configure(state="normal")
        self.btn_write.configure(state="disabled")
        self.diff = ([], [], [])
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.diff_txt.set("工作区已就绪，可以交给 AI 修改了")
        self.app.copy(self.ws, hint=f"✔ {total} 个文件已转为明文，工作区路径已复制")
        self.app.log(f"[工作区] {self.ws}")

    def open_ws(self):
        if self.ws and os.path.isdir(self.ws):
            os.startfile(self.ws)

    def _workroot_children(self):
        """%TEMP%\\明文工作区 下现有的工作区目录（名字列表）。"""
        try:
            return sorted(d for d in os.listdir(WORK_ROOT)
                          if os.path.isdir(os.path.join(WORK_ROOT, d)))
        except OSError:
            return []

    def _hint_workspaces(self):
        """启动时提示 TEMP 里还留着哪些明文工作区。"""
        dirs = self._workroot_children()
        if not dirs:
            return
        preview = "、".join(dirs[:4]) + (" 等" if len(dirs) > 4 else "")
        self.ws_txt.set("检测到 %d 个历史工作区：%s（点「清除工作区」可删除）"
                        % (len(dirs), preview))
        self.app.log("[工作区] %s 下已有 %d 个历史工作区：%s"
                     % (WORK_ROOT, len(dirs), preview))

    def _resolve_clean_target(self):
        """确定要清除哪个工作区。

        没选仓库、没生成过也必须能清 —— 旧版本这里直接弹「没有工作区」，
        结果 TEMP 里 708MB 的陈旧副本根本没有入口删掉。
        """
        if self.ws and os.path.isdir(self.ws):
            return self.ws
        candidates = self._workroot_children()
        if not candidates:
            messagebox.showinfo(
                "没有工作区",
                "没有可清除的明文工作区。\n\n工作区根目录：\n%s" % WORK_ROOT)
            return ""
        only = os.path.join(WORK_ROOT, candidates[0])
        if len(candidates) == 1:
            return only
        picked = filedialog.askdirectory(title="选择要清除的明文工作区", initialdir=WORK_ROOT,
                                         mustexist=True)
        return os.path.normpath(picked) if picked else ""

    def _ws_source_repo(self, target):
        """读构建清单，返回这个工作区当初来自哪个仓库。

        清理时要拿它做「有没有没回写的改动」的比对。不能用界面上当前选中的
        仓库 —— 练手仓库和团队仓库是两套代码，拿错基线只会报一堆假差异。
        """
        try:
            name = os.path.basename(os.path.normpath(target))
            manifest = os.path.join(TEMP, "_manifest_ws_%s.json" % name)
            if not os.path.isfile(manifest):
                return ""
            with open(manifest, encoding="utf-8") as fh:
                data = json.load(fh)
            repo = data.get("repo") if isinstance(data, dict) else ""
            return repo if repo and os.path.isdir(repo) else ""
        except Exception:
            return ""

    def clean_ws(self):
        """清除明文工作区：把留在 TEMP 里的明文副本删掉。

        回写不会自动删工作区（万一回写有问题还能重来），所以单独给一个入口。
        删除的是工作区副本，仓库里的原始文件不受影响。
        """
        if self.busy:
            return
        target = self._resolve_clean_target()
        if not target:
            return
        # 安全阀：只允许删工作区根目录下面的东西，防止手滑选到源码目录
        try:
            _root = os.path.abspath(WORK_ROOT)
            _tgt = os.path.abspath(target)
            if _tgt == _root or os.path.commonpath([_tgt, _root]) != _root:
                self.app.set_status("✘ 拒绝删除：选中的目录不在工作区根目录下")
                self.app.notice("bad", "拒绝删除",
                                ["只能清除下面这个目录里的工作区副本：%s" % _root,
                                 "选中的是：%s" % _tgt])
                return
        except ValueError:
            self.app.set_status("✘ 拒绝删除：选中的目录不在工作区根目录下")
            self.app.notice("bad", "拒绝删除",
                            ["选中的目录不在工作区根目录下：%s" % target])
            return
        # 先算清要删多少，让用户在确认框里看到真实数字（含依赖/构建目录）
        try:
            n, total = disk_usage(target)
        except Exception:
            n, total = 0, 0

        # 有未回写的改动时，额外警告
        pending = ""
        try:
            _src = self._ws_source_repo(target) or self.repo
            added, modified, _deleted = (compute_diff(target, _src)
                                         if _src and os.path.isdir(_src) else ([], [], []))
            if added or modified:
                pending = (f"\n\n⚠ 工作区里还有 {len(added) + len(modified)} 处改动没有回写，"
                           "清除后这些修改会丢失。")
        except Exception:
            pass

        if not messagebox.askyesno(
                "清除明文工作区？",
                f"将永久删除工作区里的明文副本：\n{target}\n\n"
                f"共 {n} 个文件 · {human_size(total)}\n\n"
                f"仓库里的原始文件不受影响，但明文副本删除后无法恢复。{pending}"):
            return

        self.app.set_status("正在清除工作区…")
        self.app.log(f"[清除工作区] {target}  {n} 个文件 · {human_size(total)}")
        try:
            shutil.rmtree(_lp(target), ignore_errors=False)
        except Exception as exc:
            self.app.log(f"[清除失败] {exc}")
            self.app.set_status(f"清除失败：{exc}")
            self.app.notice("bad", "清除失败",
                            [str(exc),
                             "常见原因是文件正被占用（编辑器、终端、AI 工具还开着那个目录）。",
                             "关掉占用它的程序再试。"])
            return

        if os.path.isdir(target):
            self.app.set_status("清除后目录仍然存在，可能有文件被占用，请手动检查")
            self.app.notice("warn", "未能完全删除：目录仍存在",
                            [target, "可能有程序正占着里面的文件，关掉后再试。"])
            return

        # 复位界面状态
        self.ws = ""
        self.ws_txt.set("尚未生成")
        self.diff = ([], [], [])
        self.diff_txt.set("工作区已清除")
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        for b in (self.btn_ws_open, self.btn_ws_copy, self.btn_prompt,
                  self.btn_diff, self.btn_write):
            b.configure(state="disabled")
        # 「清除工作区」始终可用：TEMP 里可能还有别的工作区要清
        self.btn_clean_ws.configure(state="normal")
        self.app.set_status(f"✔ 已清除工作区，释放 {human_size(total)}")
        self.app.log(f"[清除工作区] 完成，释放 {human_size(total)}")

    def copy_prompt(self):
        if not self.ws:
            return
        text = (f"代码明文工作副本目录：{self.ws}\n"
                "该目录未被加密，可直接读取和修改。请在副本里修改或新增文件，"
                "改完告诉我改了哪些文件，我会回写到仓库。")
        self.app.copy(text, hint="已复制给 AI 的说明")

    def diff_now(self):
        if self.busy or not self.ws or not self.repo:
            return
        self.busy = True
        self.btn_diff.configure(state="disabled")
        self.app.set_status("正在比对工作区与仓库…")
        threading.Thread(target=self._diff_work, daemon=True).start()

    def _diff_work(self):
        try:
            added, modified, deleted = compute_diff(self.ws, self.repo, probe_env())
        except Exception as e:
            self.after(0, self._diff_fail, f"比对失败：{e}")
            return
        self.after(0, self._diff_done, added, modified, deleted)

    def _diff_fail(self, msg):
        self.busy = False
        self.btn_diff.configure(state="normal")
        self.app.set_status(msg)
        self.app.notice("bad", msg)

    def _diff_done(self, added, modified, deleted):
        self.busy = False
        self.btn_diff.configure(state="normal")
        self.diff = (added, modified, deleted)
        self.tree.delete(*self.tree.get_children())
        self.empty.place_forget()
        for rel in added:
            self.tree.insert("", "end", values=(rel, "新增"), tags=("ok",))
        for rel in modified:
            self.tree.insert("", "end", values=(rel, "修改"), tags=("muted",))
        for rel in deleted:
            self.tree.insert("", "end", values=(rel, "仓库有/工作区无"), tags=("bad",))
        n = len(added) + len(modified) + len(deleted)
        self.diff_txt.set(f"新增 {len(added)} · 修改 {len(modified)} · 工作区缺少 {len(deleted)}")
        self.btn_write.configure(state="normal" if (added or modified) else "disabled")
        self.app.set_status(f"检测完成：共 {n} 处差异")

    def writeback(self):
        added, modified, deleted = self.diff
        todo = added + modified
        if not todo and not (self.del_var.get() and deleted):
            self.app.set_status("没有可回写的内容：先点「检测变更」。")
            return
        msg = f"将回写 {len(todo)} 个文件到仓库：\n{self.repo}\n\n新增 {len(added)} · 修改 {len(modified)}"
        if self.del_var.get() and deleted:
            msg += f"\n并删除仓库里的 {len(deleted)} 个文件"
        if not messagebox.askyesno("确认回写", msg):
            return
        self.busy = True
        self.btn_write.configure(state="disabled")
        self.btn_diff.configure(state="disabled")
        self.app.set_status("正在回写…")
        threading.Thread(target=self._write_work, args=(todo, deleted if self.del_var.get() else []),
                         daemon=True).start()

    def _write_work(self, todo, to_delete):
        """把工作区里的改动写回仓库。

        todo 里是「仓库里的原始相对路径」；工作区那边的文件名可能带 .txt
        （代码类文件不加 .txt 落盘就会被加密），所以要先查映射换成工作区路径。
        """
        env = probe_env()
        mapping = load_mapping(self.ws, env)     # 工作区相对路径 -> 仓库相对路径
        reverse = {orig: ws_rel for ws_rel, orig in mapping.items()}
        ok, err = 0, []
        for rel in todo:
            ws_rel = reverse.get(rel, rel)
            if rel not in reverse and _is_controlled_ext(os.path.splitext(rel)[1], env):
                # 新增的受控扩展名文件，在工作区里带的是本机安全后缀
                for suf in _suffix_list(env):
                    cand = rel + suf
                    if os.path.isfile(os.path.join(self.ws, cand)):
                        ws_rel = cand
                        break
            sp = os.path.join(self.ws, ws_rel)
            tp = os.path.join(self.repo, rel)
            try:
                if os.path.dirname(tp):
                    os.makedirs(_lp(os.path.dirname(tp)), exist_ok=True)
                with open(_lp(sp), "rb") as fh:
                    payload = fh.read()
                with open(_lp(tp), "wb") as fh:
                    fh.write(payload)      # 写回受控扩展名 -> 驱动自动加密
                with open(_lp(tp), "rb") as fh:
                    if fh.read() != payload:
                        err.append("%s（写回后内容不一致）" % rel)
                    else:
                        ok += 1
            except Exception as exc:
                err.append("%s (%s)" % (rel, exc))
        removed = 0
        for rel in to_delete:
            try:
                os.remove(_lp(os.path.join(self.repo, rel)))
                removed += 1
            except Exception as exc:
                err.append("%s (%s)" % (rel, exc))
        self.after(0, self._write_done, ok, removed, err)

    def _write_done(self, ok, removed, err):
        self.busy = False
        self.btn_diff.configure(state="normal")
        self.btn_write.configure(state="normal")
        note = f"✔ 已回写 {ok} 个文件" + (f"，删除 {removed} 个" if removed else "")
        if err:
            note = f"部分失败：成功 {ok}，失败 {len(err)}"
            for e in err:
                self.app.log(f"[回写失败] {e}")
        self.app.set_status(note)
        self.diff_now()          # 回写后自动重新比对，确认干净


def bundled_python():
    """Release 自带的便携 Python（exe / 脚本同级 python\\pythonw.exe）。"""
    bases = []
    if getattr(sys, "frozen", False):
        bases.append(os.path.dirname(os.path.abspath(sys.executable)))
    try:
        bases.append(os.path.dirname(os.path.abspath(__file__)))
    except NameError:
        pass
    for base in bases:
        for rel in ("python\\pythonw.exe", "python\\python.exe"):
            p = os.path.join(base, rel)
            if os.path.isfile(p):
                return p
    return None


def _python_candidates(require_tk=True):
    """按优先级列出能跑本脚本的 Python。

    require_tk=False 给命令行委派用：tkinter 坏掉的机器上仍然能跑 --convert。
    """
    import glob
    cands = []
    me = os.path.realpath(sys.executable) if getattr(sys, "frozen", False) else ""

    def add(p):
        if p and p not in cands and os.path.isfile(p):
            if not (me and os.path.realpath(p) == me):
                cands.append(p)

    for name in ("pythonw.exe", "python.exe", "py.exe"):
        try:
            add(shutil.which(name))
        except Exception:
            pass
    # 先试自带的 python：它就在工具目录里，最稳定，也不用老师装环境
    add(bundled_python())
    for root in (os.environ.get("LOCALAPPDATA", ""), os.environ.get("ProgramFiles", ""),
                 os.environ.get("ProgramW6432", "")):
        if not root:
            continue
        for pat in ("Programs\\Python\\Python3*\\pythonw.exe", "Python3*\\pythonw.exe",
                    "Programs\\Python\\Python3*\\python.exe", "Python3*\\python.exe"):
            try:
                for p in sorted(glob.glob(os.path.join(root, pat)), reverse=True):
                    add(p)
            except Exception:
                pass

    ok = []
    for c in cands:
        try:
            out = subprocess.run([c, "-c", "import tkinter" if require_tk else "pass"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 creationflags=CREATE_NO_WINDOW, timeout=30)
            if out.returncode == 0:
                ok.append(c)
        except Exception:
            continue
    return ok


def _python_can_read(py, path):
    """这个 Python 能不能把 path 读成明文（= 它在加密客户端白名单里）。"""
    code = ("import sys;d=open(sys.argv[1],'rb').read(16);"
            "sys.stdout.write('CIPHER' if d.startswith(%r) else 'PLAIN')" % (TSD_HEADER,))
    try:
        out = subprocess.run([_console_variant(py), "-c", code, path], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW,
                             timeout=60)
        return out.stdout.strip() == b"PLAIN"
    except Exception:
        return False


def _console_variant(py):
    """要拿子进程输出时用 python.exe（pythonw.exe 没有控制台）。"""
    if os.path.basename(py).lower() == "pythonw.exe":
        alt = os.path.join(os.path.dirname(py), "python.exe")
        if os.path.isfile(alt):
            return alt
    return py


def find_python():
    c = _python_candidates()
    return c[0] if c else None


def _self_source():
    """取回本脚本源码（给「改用 Python 重新启动」用）。

    冻结出来的 exe 里没有源文件，所以打包时把源码 base64 塞进 enc_dlp_self 模块；
    实在没有就退回 _MEIPASS 里的副本。读出来若是密文则视为取不到。
    """
    if not getattr(sys, "frozen", False):
        try:
            with open(os.path.abspath(__file__), "rb") as fh:
                return fh.read()
        except OSError:
            return None
    try:
        import enc_dlp_self
        return base64.b64decode(enc_dlp_self.SRC_B64)
    except Exception:
        pass
    try:
        with open(os.path.join(sys._MEIPASS, "stage-gui.pyw"), "rb") as fh:
            data = fh.read()
        return None if data.startswith(TSD_HEADER) else data
    except Exception:
        return None


def _delegate_plan(paths=None, child_args=None, require_tk=True):
    """挑一个「真能解密」的 Python 并写出脚本副本，返回 (ok, 说明, 命令行)。

    为什么需要实测：加密客户端的白名单是按进程算的，机器上可能同时存在
    能解密和不能解密的 Python。挑错只会让「改用 Python」变成又一次失败。
    """
    if "--delegated" in sys.argv:
        return False, ("当前已经是用 Python 启动的，但源文件还是读不出明文 —— "
                       "说明这台电脑的加密客户端连 python.exe 也没放行。\n"
                       "请点右上角「环境诊断」，把生成的报告发给 IT，"
                       "让 IT 把这个工具加进白名单。"), None
    cands = _python_candidates(require_tk=require_tk)
    if not cands:
        return False, ("没有找到可用的 Python（pythonw.exe / python.exe）。\n"
                       "Release 包自带 python\\pythonw.exe —— 请确认整个压缩包都解压了，"
                       "不要只把 exe 单独拖出来。\n"
                       "仍然不行的话，请让 IT 把这个 exe 加进加密客户端白名单。"), None
    probe = None
    for p in (paths or []):
        if p and os.path.isfile(p):
            probe = p
            break
    py = None
    if probe:
        for c in cands:
            if _python_can_read(c, probe):
                py = c
                break
        if not py:
            return False, ("找到 %d 个 Python，但没有一个能把这个文件读成明文：\n%s\n\n"
                           "说明这台电脑的加密客户端没有放行 python.exe。\n"
                           "请点右上角「环境诊断」，把报告发给 IT 处理。"
                           % (len(cands), probe)), None
    else:
        py = cands[0]
    src = _self_source()
    if not src:
        return False, "无法从 exe 里取回脚本源码。", None
    env = probe_env()
    out_dir = os.path.join(TEMP, "encdlp-bridge-self")
    out = os.path.join(out_dir, "stage-gui" + (env.get("safe_suffix") or ".txt"))
    try:
        os.makedirs(out_dir, exist_ok=True)
        with open(out, "wb") as fh:
            fh.write(src)
        with open(out, "rb") as fh:
            if fh.read(len(TSD_HEADER)) == TSD_HEADER:
                return False, "写出的脚本副本被加密了（这个后缀在这台机器上也受控）。", None
        if getattr(sys, "frozen", False):
            # 记下原 exe 的位置：被拉起来的 Python 副本靠它继续当「非白名单读者」
            try:
                with open(os.path.join(out_dir, "exe.txt"), "w", encoding="utf-8") as fh:
                    fh.write(os.path.abspath(sys.executable))
            except OSError:
                pass
    except OSError as exc:
        return False, "写出脚本副本失败：%s" % exc, None
    if child_args and any(a in ("--convert", "--selftest", "--head", "--probe", "--diag")
                          for a in child_args):
        py = _console_variant(py)
    cmd = [py, out, "--delegated"] + list(child_args or [])
    note = "已改用 %s 重新启动工具（原窗口会关闭）。" % py
    if probe:
        note += "\n（已实测它能读成明文：%s）" % os.path.basename(probe)
    return True, note, cmd


def delegate_to_python(paths=None, child_args=None):
    """exe 没被加密客户端放行时，用本机 python 重新拉起同一个工具。

    为什么可行：加密客户端的白名单里通常有 python.exe（开发工具），而打包出来的
    exe 是个陌生进程，读加密文件只能拿到密文 —— 这正是工程师电脑上
    「.cpp/.py 全丢、.hpp 没事」的原因。
    返回 (是否成功, 说明)。
    """
    ok, note, cmd = _delegate_plan(paths, child_args)
    if not ok:
        return False, note
    try:
        subprocess.Popen(cmd, close_fds=True)
    except Exception as exc:
        return False, "用 Python 启动失败：%s" % exc
    return True, note


def run_pipeline(src, dest, src_file=None, on_line=None, on_progress=None, env=None):
    """无界面跑完整流程：转换 → 浏览器全量校验/自愈 → 落盘校验 → 报告。

    界面两个页签走的是同一套函数；这里给命令行（--convert）和自动化测试用。
    返回 (data, result, vres, rows)。
    """
    env = env or probe_env(on_line=on_line)
    if src_file:
        result = stage_one(src_file, dest, on_line=on_line, env=env)
    else:
        result = stage(src, dest, on_line=on_line, env=env, on_progress=on_progress)
    if not result["items"] and not result["skipped"]:
        raise RuntimeError("这个目录里没有可转换的文件（依赖/缓存目录会被跳过）")
    vres = verify_and_rescue(dest, result["items"], env=env, on_line=on_line,
                             on_progress=on_progress)
    bad, rows = _check_plain(dest, result["items"], env)
    blocked = vres["blocked"]
    total_bad = bad + len(blocked)
    data = {"ok": (total_bad == 0 and not result["skipped"]
                   and not vres["unverified"] and vres["checked"]),
            "total": len(rows),
            "failed": total_bad,
            "bad": bad,
            "okCount": len(rows) - bad,
            "browserChecked": vres["checked"],
            "readers": list(vres.get("readers") or []),
            "rescued": vres["rescued"],
            "skippedCount": len(result["skipped"]),
            "items": [{"rel": r, "sizeKB": (s or 0) / 1024.0, "ok": w == "OK", "why": w}
                      for r, s, w in rows],
            "rows": [{"rel": r, "size": s, "why": w} for r, s, w in rows],
            "skipped": [{"file": x["file"], "error": x["error"],
                         "kind": x.get("kind") or "read_blocked"}
                        for x in result["skipped"]],
            "blocked": blocked,
            "unverified": vres["unverified"],
            "dest": dest}
    data["report"] = write_report(dest, data, env)
    return data, result, vres, rows


def _cli_convert(src, dst):
    """--convert <源目录> <目标目录>：无界面跑完整流程，结果写进诊断文件。"""
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    env = probe_env()
    lines = ["明文中转工具 v%s 转换" % VERSION,
             "源  : %s" % src,
             "目标: %s" % dst,
             env_text(env)]
    last = [0]

    def prog(done, total):
        if total and (done == total or done - last[0] >= max(1, total // 20)):
            last[0] = done
            lines.append("进度 %d/%d" % (done, total))

    try:
        if os.path.isdir(dst):
            shutil.rmtree(dst, ignore_errors=True)
        os.makedirs(dst, exist_ok=True)
        data, result, vres, rows = run_pipeline(src, dst, on_line=lines.append,
                                                on_progress=prog, env=env)
    except SourceUnreadable as e:
        lines.append("源文件解不开：%s" % e.detail)
        lines.append("拦截点：读取阶段 —— 加密驱动把密文交给了程序，转换没有开始")
        lines.append("读取程序：%s" % _reader_label())
        lines.append("问题文件：%s" % "、".join((e.paths or [])[:5]))
        if "--delegated" in sys.argv:
            lines.append("已经换过一次 Python 了仍然解不开：说明这台电脑的加密客户端"
                         "连 python.exe 也没放行。请点右上角「环境诊断」，把报告发给 IT。")
            _cli_dump(lines, "明文中转工具-转换", env)
            return 3
        ok, note, cmd = _delegate_plan(e.paths, ["--convert", src, dst], require_tk=False)
        lines.append(note)
        if not ok:
            _cli_dump(lines, "明文中转工具-转换", env)
            return 3
        lines.append("命令：%s" % " ".join(cmd))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                               timeout=3600)
            lines.append("子进程退出码：%s" % r.returncode)
            lines.append("---- 子进程输出 ----")
            lines.extend((r.stdout or "").splitlines()[-40:])
            if r.stderr:
                lines.append("---- stderr ----")
                lines.extend((r.stderr or "").splitlines()[-15:])
            _cli_dump(lines, "明文中转工具-转换", env)
            return r.returncode
        except Exception as exc:
            lines.append("改用 Python 失败：%r" % (exc,))
            _cli_dump(lines, "明文中转工具-转换", env)
            return 1
    except Exception as e:
        lines.append("转换失败：%r" % (e,))
        _cli_dump(lines, "明文中转工具-转换", env)
        return 1
    lines.append("完成：%d 个明文，%d 个跳过，%d 个失败，%d 个未校验"
                 % (data["okCount"], data["skippedCount"], data["failed"],
                    len(data["unverified"])))
    lines.append("明文复核：%s（裁判：%s）"
                 % ("已执行" if data["browserChecked"] else "未执行",
                    "、".join(data.get("readers") or _LAST_READERS or []) or "-"))
    lines.append("报告：%s" % (data.get("report") or "-"))
    if data["ok"]:
        lines.append("结论：全部明文，可以用")
    elif data["okCount"]:
        lines.append("结论：部分完成 —— 有 %d 个文件没转出来，别当完整仓库用"
                     "（完整清单见报告同目录的「_跳过清单.txt」）"
                     % data.get("skippedCount", 0))
    else:
        lines.append("结论：一个文件都没转出来 —— 当前程序读不了加密文件，"
                     "改用能解密的 Python 再跑一次（双击「启动明文中转工具.cmd」）")
    if not data["ok"]:
        lines.append("原因：%s" % _cause_summary(
            data.get("skipped") or [], data.get("blocked") or [],
            data.get("unverified") or []))
    _cli_dump(lines, "明文中转工具-转换", env)
    if data["ok"]:
        return 0
    if data["okCount"]:
        return 2          # 部分完成：有产物但缺文件
    return 4              # 一个都没转出来


def _cli_list_skip(base):
    """--list-skip <目录>：只统计不动文件，先看清会跳掉哪些目录、还剩多少文件。"""
    base = os.path.abspath(base)
    if not os.path.isdir(base):
        print("目录不存在：%s" % base)
        return 2
    skipped = []
    files = 0
    for _ in _iter_files(base, tally=skipped):
        files += 1
    print("目录      : %s" % base)
    print("会计入转换: %d 个文件" % files)
    print("被跳过目录: %d 个" % len(skipped))
    for p in skipped[:200]:
        print("  %s" % p)
    if len(skipped) > 200:
        print("  …… 其余 %d 个略" % (len(skipped) - 200))
    return 0


def _cli_delegate(targets):
    """--delegate <文件…>：实测哪个 Python 能解密，再用它跑一次 --selftest（自动化测试用）。"""
    lines = ["明文中转工具 v%s 改用 Python" % VERSION,
             "frozen：%s" % bool(getattr(sys, "frozen", False)),
             "候选 Python：%s" % ("、".join(_python_candidates()) or "无")]
    ok, note, cmd = _delegate_plan(targets, ["--selftest"], require_tk=False)
    lines.append(note)
    if ok:
        lines.append("命令：%s" % " ".join(cmd))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                               timeout=300)
            lines.append("子进程退出码：%s" % r.returncode)
            lines.append("---- 子进程输出 ----")
            lines.extend((r.stdout or "").splitlines()[-40:])
            if r.stderr:
                lines.append("---- stderr ----")
                lines.extend((r.stderr or "").splitlines()[-15:])
            ok = r.returncode == 0
        except Exception as exc:
            lines.append("子进程运行失败：%r" % (exc,))
            ok = False
    _cli_dump(lines, "明文中转工具-改用Python", probe_env())
    return 0 if ok else 5


def _cli_tag(b):
    if b is None:
        return "MISSING"
    return "CIPHERTEXT" if b.startswith(TSD_HEADER) else "PLAIN"


def _cli_dump(lines, base="明文中转工具-诊断", env=None):
    """把诊断结果落成文件并打印（无控制台时由调用方读文件，不弹任何窗口）。"""
    path = os.path.join(TEMP, _helper_name(base, env))
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError as exc:
        path = ""
        lines.append("write failed: %s" % exc)
    for ln in lines:
        try:
            print(ln)
        except Exception:
            pass
    return path


def _cli_head(lst, out):
    """--head <清单文件> <输出文件>：给别的进程当「非白名单读者」用。

    清单每行一个路径；输出每行「路径<TAB>前 16 字节 hex 或 ERR」。
    输出文件故意不带扩展名，避免被加密驱动盯上。
    """
    try:
        with open(lst, "r", encoding="utf-8-sig", errors="replace") as fh:
            paths = [ln.strip("\r\n") for ln in fh if ln.strip()]
    except OSError as exc:
        print("head: cannot read list: %s" % exc)
        return 2
    lines = []
    for p in paths:
        hx = "ERR"
        try:
            with open(_lp(p), "rb") as fh:
                hx = fh.read(16).hex()
        except Exception:
            hx = "ERR"
        lines.append("%s\t%s" % (p, hx))
    try:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError as exc:
        print("head: cannot write out: %s" % exc)
        return 2
    return 0


def _cli_probe(targets):
    """--probe <文件或目录…>：打印 python 视角与浏览器视角的文件头（纯 ASCII 标签）。"""
    files = []
    for t in targets:
        if os.path.isdir(t):
            files.extend(list(_iter_files(t))[:20])
        elif os.path.isfile(t):
            files.append(t)
    if not files:
        print("no files")
        return 1
    heads = _truth_heads(files, wait_seconds=60)
    lines = ["readers: %s" % ("、".join(_LAST_READERS) or "none")]
    for p in files:
        try:
            with open(_lp(p), "rb") as fh:
                py = fh.read(16)
        except OSError as exc:
            py = None
            lines.append("PYERR %s %s" % (p, exc))
        lines.append("FILE %s" % p)
        lines.append("  PY      %s  %s" % (py.hex() if py else "-", _cli_tag(py)))
        bh = heads.get(p)
        lines.append("  TRUTH   %s  %s" % (bh.hex() if bh else "-", _cli_tag(bh)))
    _cli_dump(lines, "明文中转工具-probe", probe_env())
    return 0


def _cli_diag():
    """--diag：把环境探测结果写进 %TEMP% 下的诊断文件，方便远程排查。"""
    env = probe_env(force=True)
    lines = ["明文中转工具 v%s 诊断" % VERSION,
             "时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
             "frozen：%s" % bool(getattr(sys, "frozen", False)),
             "executable：%s" % sys.executable,
             "browser：%s" % (_find_chrome() or "未找到"),
             env_text(env),
             "controlled：%s" % (env.get("controlled") or "未探测"),
             "safe_suffix：%s" % env.get("safe_suffix"),
             "python：%s" % (find_python() or "未找到")]
    _cli_dump(lines, "明文中转工具-诊断", env)
    return 0


if __name__ == "__main__":
    if "--all" in sys.argv:
        # 明确要「完整副本」时连 build-/node_modules 一起转（默认仍然跳过）
        INCLUDE_BUILD_DIRS = True
    if "--list-skip" in sys.argv:
        _i = sys.argv.index("--list-skip")
        _a = sys.argv[_i + 1:_i + 2]
        if not _a:
            print("usage: --list-skip <目录>")
            raise SystemExit(2)
        raise SystemExit(_cli_list_skip(_a[0]))
    if "--head" in sys.argv:
        _i = sys.argv.index("--head")
        _a = sys.argv[_i + 1:_i + 3]
        if len(_a) < 2:
            print("usage: --head <清单文件> <输出文件>")
            raise SystemExit(2)
        raise SystemExit(_cli_head(_a[0], _a[1]))
    if "--convert" in sys.argv:
        _i = sys.argv.index("--convert")
        _a = sys.argv[_i + 1:_i + 3]
        if len(_a) < 2:
            print("usage: --convert <源目录> <目标目录> [--all]")
            raise SystemExit(2)
        raise SystemExit(_cli_convert(_a[0], _a[1]))
    if "--delegate" in sys.argv:
        raise SystemExit(_cli_delegate(sys.argv[sys.argv.index("--delegate") + 1:]))
    if "--probe" in sys.argv:
        raise SystemExit(_cli_probe(sys.argv[sys.argv.index("--probe") + 1:]))
    if "--diag" in sys.argv:
        raise SystemExit(_cli_diag())
    if "--selftest" in sys.argv:
        print("版本     :", VERSION)
        print("工具目录 :", TOOLS)
        print("中转目录 :", UPLOAD_ROOT)
        print("工作区   :", WORK_ROOT)
        print("浏览器   :", _find_chrome() or "未找到（将改用自带 exe / PowerShell 当裁判）")
        try:
            with open(__file__, "rb") as _fh:
                _head = _fh.read(16)
            print("自身字节 :", _head, "->",
                  "被加密了，请另存为 .pyw" if _head.startswith(TSD_HEADER) else "正常")
        except (OSError, NameError):
            print("自身字节 : （冻结版 exe，跳过）")
        # 冒烟：写个临时文件，让所有裁判读回来，确认校验链路可用
        _tmp = os.path.join(TEMP, "_selftest_probe.bin")
        with open(_tmp, "wb") as _fh:
            _fh.write(b"selftest-ok")
        _h = _truth_heads([_tmp]).get(_tmp)
        print("裁判可用 :", "、".join(_LAST_READERS) or "无（无法校验明文！）")
        print("裁判读回 :", _h, "->",
              "正常" if _h and _h.startswith(b"selftest-ok") else "异常")
        try:
            os.remove(_tmp)
        except OSError:
            pass
        raise SystemExit(0)
    if not _TK_OK:
        _show_fatal(_tk_missing_msg())
        raise SystemExit(1)
    try:
        App().mainloop()
    except SystemExit:
        raise
    except BaseException:
        _tb = _crash("mainloop")
        _show_fatal("程序异常退出。\n\n" + _tb[-2000:] + "\n\n日志：" + CRASH_LOG)
        raise SystemExit(1)
