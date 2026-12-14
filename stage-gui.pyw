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
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.2.1"

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except Exception as _exc:       # 精简版 Python 常常没带 tcl/tk，双击后不能静默退出
    _msg = ("启动失败：无法加载图形界面（tkinter）。\n\n"
            "请安装官方 Python 3.8+（安装时勾选 tcl/tk 与 Add python.exe to PATH），"
            "或换一台装了完整 Python 的电脑。\n\n"
            "系统返回：" + repr(_exc))
    try:
        ctypes.windll.user32.MessageBoxW(None, _msg, "明文中转工具 · 启动失败", 0x10)
    except Exception:
        sys.stderr.write(_msg + "\n")
    raise SystemExit(1)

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
        if low in skip or low.startswith(SKIP_PREFIX) or _is_reparse(full):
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


def _upload_name(rel):
    """决定上传副本的文件名。

    * 受控扩展名（.py/.cpp/.doc …）：写原名会被驱动重新加密，
      所以加 .txt 变成不受控扩展名，明文才保得住；
    * 其它扩展名（.docx/.pdf/.zip/.csv …）：保持原名，这样上传后
      Word / PDF 阅读器 / 平台能正常识别，不需要手动改名。
    """
    if os.path.splitext(rel)[1].lower() in CONTROLLED_EXT:
        return rel + ".txt"
    return rel


def is_encrypted(path):
    """只看磁盘文件头，判断是否带加密头。"""
    try:
        with open(path, "rb") as fh:
            return fh.read(len(TSD_HEADER)) == TSD_HEADER
    except OSError:
        return False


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
            "h=Array.from(b.slice(0,16)).map(x=>x.toString(16).padStart(2,'0')).join('');"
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
            try:
                result[path] = bytes.fromhex(head_hex) if head_hex else None
            except ValueError:
                result[path] = None       # 'ERR'：浏览器打不开这个文件
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def search_head(blob):
    """从 --dump-dom 的输出里取出 HEADHEX...ENDHEAD 之间的内容。"""
    m = re.search(rb"HEADHEX([^<]*)ENDHEAD", blob or b"")
    return m.group(1).decode("ascii", "replace") if m else None


def _browser_verify(dest, items):
    """用浏览器视角校验每个上传副本是不是明文。

    返回 (问题文件相对路径列表, 是否真的执行了浏览器校验)。
    """
    if not items:
        return [], False
    heads = _browser_heads([it["final"] for it in items])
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


def _materialize(src_file, final, on_line=None):
    """把 src_file 读成明文写到 final，返回 (最终路径, 大小, sha256)。

    读源（驱动对 python 透明解密）-> 写 <final>.bin（不受控扩展名）
    -> 确认中间副本没有加密头 -> os.replace 改名（只动元数据）。

    注意：这里的文件头检查只能证明「python 看到的」是明文，
    真正的明文判定要等 _browser_verify（浏览器视角）。
    """
    os.makedirs(_lp(os.path.dirname(final)), exist_ok=True)
    tmp = final + ".bin"
    digest = hashlib.sha256()
    size = 0
    with open(_lp(src_file), "rb") as fi, open(_lp(tmp), "wb") as fo:
        first = fi.read(len(TSD_HEADER))
        if first == TSD_HEADER:
            # 源文件本身在本机解不开，别浪费时间拷贝整份
            fo.close()
            os.remove(_lp(tmp))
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
        os.remove(_lp(tmp))
        raise OSError("中间副本仍被加密，转换未生效")

    if os.path.exists(_lp(final)):
        os.remove(_lp(final))
    os.replace(_lp(tmp), _lp(final))
    return final, size, digest.hexdigest()


def stage(src, dst, on_line=None):
    """把 src 目录里的文件读成明文写到 dst。

    文件名策略见 _upload_name；同名冲突会自动加 (2)(3) 序号。
    junction 与构建目录会被跳过，跳过的清单放在 skippedDirs 里。
    返回 {"items": [...], "skipped": [...], "skippedDirs": [...]}。

    为什么用线程池：
        单个文件的耗时几乎全花在 open/read/write 这类系统调用上
        （加密驱动每次 open 都要做一次解密判定，约 4ms），这段时间 CPython
        是释放 GIL 的，所以并发能近似线性加速。
        实测 1000 个小文件：串行 6.9s → 8 线程 1.5s。
        文件名仍由主线程预先分配，结果顺序与串行完全一致。
    """
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    if not os.path.isdir(src):
        raise FileNotFoundError("源目录不存在: %s" % src)
    os.makedirs(_lp(dst), exist_ok=True)

    skipped_dirs = []
    paths = list(_iter_files(src, tally=skipped_dirs))

    # 先单线程定好目标名，保证 _unique_name 的结果稳定可复现
    used = set()
    plan = []
    for path in paths:
        rel = os.path.relpath(path, src)
        plan.append((path, rel, os.path.join(dst, _unique_name(_upload_name(rel), used))))

    def _one(job):
        path, rel, final = job
        try:
            final, size, sha = _materialize(path, final)
            return ({"rel": rel, "size": size, "sha256": sha, "final": final}, None)
        except Exception as exc:
            return (None, {"file": rel, "error": str(exc)})

    items, skipped = [], []
    workers = min(8, max(2, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for item, err in pool.map(_one, plan):
            if err:
                skipped.append(err)
                if on_line:
                    on_line("跳过 %s：%s" % (err["file"], err["error"]))
            else:
                items.append(item)
                if on_line:
                    on_line("明文 %-40s -> %-34s %8.1f KB"
                            % (item["rel"], os.path.basename(item["final"]),
                               item["size"] / 1024.0))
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


def stage_one(src_file, out_dir, on_line=None):
    """单个文件 → 明文副本。"""
    src_file = os.path.abspath(src_file)
    out_dir = os.path.abspath(out_dir)
    if not os.path.isfile(src_file):
        raise FileNotFoundError("文件不存在: %s" % src_file)
    os.makedirs(_lp(out_dir), exist_ok=True)
    rel = os.path.basename(src_file)
    final = os.path.join(out_dir, _upload_name(rel))
    final, size, sha = _materialize(src_file, final)
    if on_line:
        on_line("明文 %-40s -> %-34s %8.1f KB" % (rel, os.path.basename(final), size / 1024.0))
    return {"items": [{"rel": rel, "size": size, "sha256": sha, "final": final}], "skipped": []}


def rescue_ciphertext(dest, items, on_line=None):
    """自愈：浏览器判定为密文的副本，改名成 .txt 之后重新校验。

    适用场景：某个扩展名其实也被驱动管控（我们的受控清单没覆盖到）。
    改名只动元数据，不会改变内容；如果本来就写着密文，改名也救不回来，
    这时保留原样让上层报错，用户知道要重发或走解密授权。

    返回未能修复的相对路径列表。
    """
    bad, checked = _browser_verify(dest, items)
    if not checked or not bad:
        return []

    retry = []
    for it in items:
        rel = os.path.relpath(it["final"], dest)
        if rel not in bad:
            continue
        if it["final"].lower().endswith(".txt"):
            retry.append(it)          # 已经是 .txt 还密文，改名没意义
            continue
        new_final = it["final"] + ".txt"
        try:
            os.replace(_lp(it["final"]), _lp(new_final))
        except OSError as exc:
            if on_line:
                on_line("改名失败 %s：%s" % (rel, exc))
            retry.append(it)
            continue
        if on_line:
            on_line("浏览器读到密文，已改名为 %s" % os.path.basename(new_final))
        it["final"] = new_final

    if not retry:
        return []
    # 只复核被改过名的那些，文件少，仍然只启动一次浏览器
    heads = _browser_heads([it["final"] for it in retry])
    still_bad = []
    for it in retry:
        head = heads.get(it["final"])
        if head is None or head.startswith(TSD_HEADER):
            still_bad.append(os.path.relpath(it["final"], dest))
    return still_bad


# ---------------- 通用 ----------------


def _check_plain(dest, items):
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
            with open(_lp(os.path.join(dest, "_文件映射.txt")), "w", encoding="utf-8") as fh:
                fh.write("下面这些文件的原名会被加密，所以加了 .txt 保住明文。\n")
                fh.write("上传后把结尾的 .txt 去掉即可还原原名。\n\n")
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


WS_MAP_NAME = "_工作区映射.json"


def save_mapping(ws, items):
    """记下「工作区里的文件名 → 仓库里的原始相对路径」，回写时据此还原。

    代码类文件进工作区时会加 .txt（否则落盘就被加密），
    回写必须写回原名，否则仓库里会多出一堆 .txt。
    """
    mapping = {os.path.relpath(it["final"], ws): it["rel"] for it in items}
    try:
        os.makedirs(_lp(ws), exist_ok=True)
        with open(_lp(os.path.join(ws, WS_MAP_NAME)), "w", encoding="utf-8") as fh:
            json.dump(mapping, fh, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return mapping


def load_mapping(ws):
    """读回 save_mapping 写的映射；不存在就返回空字典（等价于不改名）。"""
    path = os.path.join(ws, WS_MAP_NAME)
    if not os.path.isfile(_lp(path)):
        return {}
    try:
        with open(_lp(path), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def orig_rel(rel, mapping):
    """工作区里的文件名 -> 仓库里的原始相对路径。

    构建时已经在映射表里的，查表即可；AI 新增的文件不在表里，但受控扩展名同样
    按约定加了 .txt（不然落盘就被加密），所以这里也要把后缀去掉 —— 否则比对会
    把它当成「新增 .hpp.txt、同时缺 .hpp」两条，回写也会写出一个 .txt。
    """
    if rel in mapping:
        return mapping[rel]
    if rel.lower().endswith(".txt"):
        stem = rel[:-4]
        if _upload_name(stem) == rel:
            return stem
    return rel


def compute_diff(ws, src):
    """工作区相对仓库的 新增 / 修改 / 删除（按仓库原始文件名比较）。"""
    mapping = load_mapping(ws)
    ws_files = {}
    for rel, path in walk_files(ws).items():
        if os.path.basename(rel) in (WS_MAP_NAME, "_文件映射.txt"):
            continue                       # 工具自己的工作区文件，不算改动
        ws_files[orig_rel(rel, mapping)] = path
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
        self.geometry(f"{int(1000 * self.s)}x{int(860 * self.s)}")
        self.minsize(int(920 * self.s), int(760 * self.s))
        self.configure(bg=BG)

        self.status = tk.StringVar(value="选择上面的模式开始")
        self.log_open = False

        self._styles()
        self._layout()
        self._center()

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
        tk.Label(head, text="明文中转工具", bg="#0f172a", fg="#ffffff",
                 font=(FONT, 15, "bold")).pack(anchor="w", padx=26, pady=(14, 0))
        tk.Label(head, text="绕过文档透明加密：给浏览器上传用，也给 AI 读代码用",
                 bg="#0f172a", fg="#94a3b8", font=(FONT, 9)).pack(anchor="w", padx=26)

        wrap = tk.Frame(self, bg=BG)
        wrap.pack(fill="both", expand=True, padx=22, pady=(12, 0))

        nb = ttk.Notebook(wrap)
        nb.pack(fill="both", expand=True)
        self.upload = UploadTab(nb, self)
        self.workspace = WorkspaceTab(nb, self)
        nb.add(self.upload, text="① 上传中转")
        nb.add(self.workspace, text="② AI 工作区")

        tk.Label(wrap, textvariable=self.status, bg=BG, fg=MUTED, font=(FONT, 9),
                 anchor="w").pack(side="bottom", fill="x", pady=(8, 8))

        self.log_wrap = tk.Frame(wrap, bg=BG)
        self.log_wrap.pack(side="bottom", fill="x")
        self.log_btn = ttk.Button(self.log_wrap, text="查看运行日志 ▾", style="Ghost.TButton",
                                  command=self.toggle_log)
        self.log_btn.pack(anchor="w", pady=(0, 6))
        self.log_body = tk.Frame(self.log_wrap, bg="#0f172a")
        self.log_text = tk.Text(self.log_body, height=9, font=("Consolas", 9), bg="#0f172a",
                                fg="#cbd5e1", insertbackground="#cbd5e1", relief="flat", wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=8)
        self.log_text.configure(state="disabled")

    def _center(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        self.geometry(f"+{(self.winfo_screenwidth() - w) // 2}+{max(0, (self.winfo_screenheight() - h) // 5)}")

    # 共享
    def set_status(self, text):
        self.status.set(text)

    def log(self, text):
        if not self.log_open:
            self.toggle_log()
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

    def copy(self, text, hint="已复制"):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status(f"{hint}：{text}")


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


# ---------------- 模式一：上传中转 ----------------
class UploadTab(tk.Frame):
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
        self.bar = ttk.Progressbar(col2, mode="indeterminate", style="Bar.Horizontal.TProgressbar")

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

    def pick_file(self):
        f = filedialog.askopenfilename(title="选择要转换的单个文件（例如加密的 PDF）")
        if not f:
            return
        self.src_file = os.path.normpath(f)
        self.src = os.path.dirname(self.src_file)
        base = os.path.splitext(os.path.basename(self.src_file))[0]
        self.name.set(base + "_明文")
        self.src_label.configure(text=self.src_file)
        if not self.src_label.winfo_ismapped():
            self.src_label.pack(fill="x", pady=(8, 0))
        self.btn_run.configure(state="normal")
        try:
            size = os.path.getsize(self.src_file)
        except OSError:
            size = 0
        self.count_txt.set("单个文件 · %s" % human_size(size))
        self.app.set_status("已选择文件，点「开始转换」")

    def pick(self):
        d = filedialog.askdirectory(title="选择要上传的文件夹")
        if not d:
            return
        self.src_file = ""
        self.src = os.path.normpath(d)
        self.name.set(os.path.basename(self.src))
        self.src_label.configure(text=self.src)
        if not self.src_label.winfo_ismapped():
            self.src_label.pack(fill="x", pady=(8, 0))
        self.btn_run.configure(state="normal")
        self.count_txt.set("正在统计…")
        self.app.set_status("文件夹已选择，点「开始转换」")
        threading.Thread(target=self._scan, daemon=True).start()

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
        self.bar.pack(fill="x", pady=(12, 0))
        self.bar.start(12)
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
            if src_file:
                result = stage_one(
                    src_file, dest, on_line=lambda l: self.after(0, self.app.log, l))
                self.after(0, self.app.log, "单个文件: " + src_file)
            else:
                result = stage(src, dest, on_line=lambda l: self.after(0, self.app.log, l))
                _report_skipped_dirs(self, result)

            if not result["items"] and not result["skipped"]:
                raise RuntimeError("这个目录里没有可转换的文件（依赖/缓存目录会被跳过）")

            # 浏览器视角校验 + 自愈：判定为密文的副本自动改名成 .txt 再验一次。
            # 只启动一次浏览器，耗时与文件数量基本无关。
            if _find_chrome():
                still_bad = rescue_ciphertext(
                    dest, result["items"], on_line=lambda l: self.after(0, self.app.log, l))
            else:
                # 没装 Chrome/Edge 也能用，只是少了浏览器级复核，要明确告知
                still_bad = []
                self.after(0, self.app.log,
                           "提示：未找到 Chrome/Edge，浏览器级复核已跳过"
                           "（哈希与文件头校验仍有效）。")
            bad, rows = _check_plain(dest, result["items"])

            with open(manifest, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=1)

            total_bad = bad + len(still_bad)
            data = {"ok": total_bad == 0,
                    "total": len(rows),
                    "failed": total_bad,
                    "bad": bad,
                    "skippedCount": len(result["skipped"]),
                    "items": [{"rel": r, "sizeKB": (s or 0) / 1024.0,
                               "ok": w == "OK", "why": w} for r, s, w in rows],
                    "rows": [{"rel": r, "size": s, "why": w} for r, s, w in rows],
                    "skipped": [{"file": x["file"], "error": x["error"]} for x in result["skipped"]],
                    "blocked": still_bad,
                    "dest": dest}
            with open(report, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)

            for rel, size, why in rows:
                if why != "OK":
                    self.after(0, self.app.log,
                               "%-40s %8.1fKB  %s" % (rel, (size or 0) / 1024.0, why))
            self.after(0, self.app.log,
                       "完成：%d 个文件已转明文，%d 个跳过，%d 个失败"
                       % (len(rows) - bad, len(result["skipped"]), total_bad))
            if still_bad:
                self.after(0, self.app.log,
                           "以下文件连浏览器都读不到明文（源文件在本机解不开）："
                           + "、".join(still_bad))
        except Exception as e:
            self.after(0, self._fail, f"转换失败：{e}")
            return
        self.after(0, self._done, data)

    def _reset(self):
        self.busy = False
        self.bar.stop()
        self.bar.pack_forget()
        self.btn_pick.configure(state="normal")
        try:
            self.btn_pick_file.configure(state="normal")
        except AttributeError:
            pass
        self.btn_run.configure(state="normal")

    def _fail(self, msg):
        self._reset()
        self.app.set_status(msg)
        messagebox.showerror("转换失败", msg)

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

        if not data.get("ok"):
            self.badge3.configure(bg=BAD)
            self.app.set_status(f"✘ 有 {failed} 个文件没转成明文，先别上传")
            for b in (self.btn_open, self.btn_clean):
                b.configure(state="normal")
            messagebox.showwarning(
                "有文件没转换成功",
                f"有 {failed} 个文件没通过校验，请看红色行和日志。\n\n"
                "如果是「源文件在本机不可解密」，说明这个文件本机没有解密权限，"
                "需要让发送方重发，或走 IT 授权。")
        elif skipped:
            self.badge3.configure(bg="#d97706")
            self.app.copy(dest, hint=f"✔ {total - failed} 个已转明文（{skipped} 个源文件解不开，已跳过）")
            self.app.set_status(
                f"⚠ {total} 个已转明文，另有 {skipped} 个源文件本机解不开，已跳过（见红色行）")
            for b in (self.btn_copy, self.btn_open, self.btn_clean):
                b.configure(state="normal")
        else:
            self.badge3.configure(bg=OK)
            for b in (self.btn_copy, self.btn_open, self.btn_clean):
                b.configure(state="normal")
            self.app.copy(dest, hint=f"✔ {total} 个文件已转明文，路径已复制")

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
            messagebox.showerror(
                "拒绝删除",
                f"目标不在中转目录内，已取消：\n{target}\n\n只允许删除 {root} 下面的内容。")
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
            messagebox.showerror(
                "清理失败",
                f"{exc}\n\n常见原因是文件被占用（浏览器上传面板、编辑器还开着这个目录）。"
                "关掉占用它的程序再试。")
            return
        if os.path.isdir(target):
            self.app.set_status("清理后目录仍存在，可能有文件被占用")
            messagebox.showwarning("未能完全删除", f"目录仍存在：\n{target}")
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
class WorkspaceTab(tk.Frame):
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
        tk.Label(col1, textvariable=self.repo_info if hasattr(self, "repo_info") else tk.StringVar(
            value="未选择仓库"), bg=CARD, fg=MUTED, font=(FONT, 9)).pack(anchor="w")
        self.repo_info = tk.StringVar(value="未选择仓库")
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
        self.bar = ttk.Progressbar(col2, mode="indeterminate", style="Bar.Horizontal.TProgressbar")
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
        if not d:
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

    def build(self):
        if self.busy or not self.repo:
            return
        if os.path.isdir(self.ws) and os.listdir(self.ws):
            if not messagebox.askyesno(
                    "覆盖工作区？",
                    "工作区已存在，重新生成会丢掉里面未回写的修改。\n\n"
                    f"{self.ws}\n\n确定继续？"):
                return
        name = os.path.basename(self.repo) or "workspace"
        self.busy = True
        self.btn_build.configure(state="disabled")
        self.btn_diff.configure(state="disabled")
        self.btn_write.configure(state="disabled")
        self.app.set_status("正在生成明文工作区…")
        self.bar.pack(fill="x", pady=(12, 0))
        self.bar.start(12)
        threading.Thread(target=self._build_work, args=(self.repo, name, self.ws), daemon=True).start()

    def _build_work(self, repo, name, ws):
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
            result = stage(repo, ws, on_line=lambda l: self.after(0, self.app.log, l))
            _report_skipped_dirs(self, result)
            save_mapping(ws, result["items"])       # 回写时靠它还原原始文件名
            result["repo"] = repo                   # 记下来源仓库：清理时比对必须用它
            with open(manifest, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=1)

            bad, rows = _check_plain(ws, result["items"])
            data = {"ok": bad == 0, "total": len(rows), "failed": bad,
                    "skippedCount": len(result["skipped"]),
                    "rows": [{"rel": r, "size": s, "why": w} for r, s, w in rows],
                    "skipped": [{"file": x["file"], "error": x["error"]} for x in result["skipped"]],
                    "dest": ws}
            for rel, size, why in rows:
                if why != "OK":
                    self.after(0, self.app.log,
                               "%-40s %8.1fKB  %s" % (rel, (size or 0) / 1024.0, why))
        except Exception as e:
            self.after(0, self._build_fail, f"生成失败：{e}")
            return
        self.after(0, self._build_done, data)

    def _build_reset(self):
        self.busy = False
        self.bar.stop()
        self.bar.pack_forget()
        self.btn_build.configure(state="normal")

    def _build_fail(self, msg):
        self._build_reset()
        self.app.set_status(msg)
        messagebox.showerror("生成失败", msg)

    def _build_done(self, data):
        self._build_reset()
        total = data.get("total", 0)
        if not data.get("ok"):
            self.app.set_status(f"✘ 有 {data.get('failed', 0)} 个文件转换失败，请看日志")
            messagebox.showwarning("生成未全部通过", "有文件没转成功，先看日志再继续。")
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
                messagebox.showerror(
                    "拒绝删除",
                    "只能清除下面这个目录里的工作区副本：\n%s\n\n选中的是：\n%s"
                    % (_root, _tgt))
                return
        except ValueError:
            messagebox.showerror("拒绝删除", "选中的目录不在工作区根目录下：\n%s" % target)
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
            messagebox.showerror(
                "清除失败",
                f"{exc}\n\n常见原因是文件正被占用（编辑器、终端、AI 工具还开着那个目录）。"
                "关掉占用它的程序再试。")
            return

        if os.path.isdir(target):
            self.app.set_status("清除后目录仍然存在，可能有文件被占用，请手动检查")
            messagebox.showwarning(
                "未能完全删除",
                f"目录仍存在：\n{target}\n\n可能有程序正占着里面的文件，关掉后再试。")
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
            added, modified, deleted = compute_diff(self.ws, self.repo)
        except Exception as e:
            self.after(0, self._diff_fail, f"比对失败：{e}")
            return
        self.after(0, self._diff_done, added, modified, deleted)

    def _diff_fail(self, msg):
        self.busy = False
        self.btn_diff.configure(state="normal")
        self.app.set_status(msg)
        messagebox.showerror("比对失败", msg)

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
            messagebox.showinfo("没有可回写的内容", "先点「检测变更」。")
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
        mapping = load_mapping(self.ws)          # 工作区相对路径 -> 仓库相对路径
        reverse = {orig: ws_rel for ws_rel, orig in mapping.items()}
        ok, err = 0, []
        for rel in todo:
            ws_rel = reverse.get(rel, rel)
            if rel not in reverse and _upload_name(rel) != rel:
                cand = rel + ".txt"      # 新增的受控扩展名文件在工作区里带 .txt
                if os.path.isfile(os.path.join(self.ws, cand)):
                    ws_rel = cand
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


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        print("版本     :", VERSION)
        print("工具目录 :", TOOLS)
        print("中转目录 :", UPLOAD_ROOT)
        print("工作区   :", WORK_ROOT)
        print("浏览器   :", _find_chrome() or "未找到（将无法做浏览器级校验）")
        with open(__file__, "rb") as _fh:
            _head = _fh.read(16)
        print("自身字节 :", _head, "->",
              "被加密了，请另存为 .pyw" if _head.startswith(TSD_HEADER) else "正常")
        # 冒烟：写个临时文件，用浏览器读回来，确认校验链路可用
        _tmp = os.path.join(TEMP, "_selftest_probe.txt")
        with open(_tmp, "wb") as _fh:
            _fh.write(b"selftest-ok")
        _h = _browser_heads([_tmp]).get(_tmp)
        print("浏览器读回:", _h, "->", "正常" if _h and _h.startswith(b"selftest-ok") else "异常")
        try:
            os.remove(_tmp)
        except OSError:
            pass
        raise SystemExit(0)
    try:
        App().mainloop()
    except SystemExit:
        raise
    except BaseException:
        _tb = _crash("mainloop")
        _show_fatal("程序异常退出。\n\n" + _tb[-2000:] + "\n\n日志：" + CRASH_LOG)
        raise SystemExit(1)
