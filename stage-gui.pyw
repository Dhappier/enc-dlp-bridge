# encoding=utf-8
"""
明文中转工具（GUI · 双模式）

模式一「上传中转」：把加密目录转成明文副本，供浏览器上传到算法平台。
模式二「AI 工作区」：把 GitLab 拉下来的加密仓库转成 AI 可读可改的明文工作区，
                     AI 改完后再回写进仓库（驱动会自动重新加密）。

原理（实测于 TSD/TEC 透明加密）：
    python 读源文件（授权应用 -> 明文）
      -> 写成 xxx.ext.bin（不受控扩展名，不被加密）
      -> PowerShell 改名回原名（只动元数据，保持明文）
      -> sha256 + 文件头双重校验

本程序运行在 python.exe 下，而 python 改名会被强制加密，所以改名/校验交给
PowerShell 子进程（stage-plaintext.ps1）。保存为 .pyw 是因为 .py 会被加密。
"""
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

TOOLS = os.path.dirname(os.path.abspath(__file__))
PS1 = os.path.join(TOOLS, "stage-plaintext.ps1")
TEMP = os.environ.get("TEMP", tempfile.gettempdir())
UPLOAD_ROOT = os.path.join(TEMP, "上传中转")
WORK_ROOT = os.path.join(TEMP, "明文工作区")

# ---------- 配置与落盘探测 ----------
SETTINGS = os.path.join(TOOLS, "settings.json")


def load_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_settings(d):
    try:
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def work_root():
    return load_settings().get("workspace_root") or WORK_ROOT


def probe_plain(dirpath):
    """该目录能否留下明文：写 .safe -> 改名成 .cpp -> 用非授权进程读文件头。

    这与实际流程完全一致（python 写 .safe + PowerShell 改名），
    结果为准：True = 该目录里我们产出的文件会是明文。
    """
    src = os.path.join(dirpath, "_pi_probe.safe")
    dst = os.path.join(dirpath, "_pi_probe.cpp")
    try:
        os.makedirs(dirpath, exist_ok=True)
        with open(src, "wb") as f:
            f.write(b"// probe\nint main(){return 0;}\n")
        # 先改名，再等驱动完成（加密是异步的，读太快会误判为明文）
        run_ps(f"Move-Item '{q(src)}' '{q(dst)}' -Force")
        if not os.path.exists(dst):
            return False
        time.sleep(3.5)
        _code, out = run_ps(
            f"$b=[IO.File]::ReadAllBytes('{q(dst)}');"
            "[Text.Encoding]::ASCII.GetString($b,0,[Math]::Min(12,$b.Length))")
        return not out.strip().startswith("%TSD")
    except Exception:
        return False
    finally:
        for p in (src, dst):
            try:
                os.remove(p)
            except Exception:
                pass
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

SKIP_DIRS = {".git", ".svn", ".hg", ".idea", ".vs", "__pycache__", "node_modules",
             ".venv", "venv", "env", ".mypy_cache", ".pytest_cache", "dist", "build"}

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


# ---------------- 通用 ----------------
def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} GB"


def q(s):
    return str(s).replace("'", "''")


def run_ps(args_ps, on_line=None):
    """在 PowerShell 里调用脚本，返回 (exitcode, 全部输出)。"""
    inner = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + args_ps + "; exit $LASTEXITCODE"
    p = subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", inner],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW)
    lines = []
    for line in p.stdout:
        line = line.rstrip()
        lines.append(line)
        if on_line:
            on_line(line)
    return p.wait(), "\n".join(lines)


def scan_tree(path):
    n, total = 0, 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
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
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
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


def compute_diff(ws, src):
    """工作区相对仓库的 新增 / 修改 / 删除。"""
    w, s = walk_files(ws), walk_files(src)
    added, modified, deleted = [], [], []
    for rel, wp in w.items():
        if rel not in s:
            added.append(rel)
        else:
            try:
                if file_hash(wp) != file_hash(s[rel]):
                    modified.append(rel)
            except OSError:
                modified.append(rel)
    deleted = [rel for rel in s if rel not in w]
    return sorted(added), sorted(modified), sorted(deleted)

PROTECTED_EXT = {".py", ".pyw", ".cpp", ".hpp", ".h", ".c", ".cc", ".cs", ".java",
                 ".js", ".ts", ".go", ".rs", ".doc", ".docx", ".xls", ".xlsx",
                 ".ppt", ".pptx", ".pdf"}

# 这些后缀本来就不受加密控制；若内容仍是密文，说明文件是被“改名”弄坏的
PLAIN_EXT = {".safe", ".bak", ".save", ".orig", ".bin"}


def snapshot_tree(base):
    """给目录拍“指纹”：相对路径 -> (大小, 修改时间)，用来证明源目录没被动过。"""
    snap = {}
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = os.path.join(root, f)
            try:
                st = os.stat(p)
                snap[os.path.relpath(p, base)] = (st.st_size, st.st_mtime_ns)
            except OSError:
                snap[os.path.relpath(p, base)] = (-1, -1)
    return snap


def snapshot_changes(before, after):
    """两次指纹的差异（新增 / 修改 / 删除）；返回空列表表示源目录完全没动。"""
    changes = []
    for rel, v in after.items():
        if rel not in before:
            changes.append(("新增", rel))
        elif before[rel] != v:
            changes.append(("被修改", rel))
    for rel in before:
        if rel not in after:
            changes.append(("被删除", rel))
    return changes


def scan_broken(base, limit=4000):
    """找出被“改名”毁掉的文件：不受控后缀，但文件头仍是 TSD 密文。"""
    bad, checked = [], 0
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if os.path.splitext(f)[1].lower() not in PLAIN_EXT:
                continue
            checked += 1
            if checked > limit:
                return bad
            try:
                with open(os.path.join(root, f), "rb") as fh:
                    head = fh.read(16)
            except OSError:
                continue
            if head.startswith(b"%TSD-Header"):
                bad.append(os.path.relpath(os.path.join(root, f), base))
    return bad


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
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("明文中转工具")
        _ico = os.path.join(TOOLS, "icon.ico")
        if os.path.isfile(_ico):
            try:
                self.iconbitmap(_ico)
            except Exception:
                pass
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

        # 启动后自动自检一次工作区目录（万一加密策略变了能马上发现）
        self.after(1200, self.workspace.check_root)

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
        self.name = tk.StringVar()
        self.path_txt = tk.StringVar(value="尚未生成")
        self.count_txt = tk.StringVar(value="未选择文件夹")
        self.busy = False

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=16)

        c1, col1, _ = make_step(body, "1", "选择要上传的文件夹", "支持加密目录，转换后得到明文副本")
        c1.pack(fill="x")
        tk.Label(col1, textvariable=self.count_txt, bg=CARD, fg=MUTED, font=(FONT, 9)).pack(anchor="w")
        self.btn_pick = ttk.Button(col1, text="浏览文件夹…", style="Primary.TButton",
                                   command=self.pick)
        self.btn_pick.pack(anchor="w", pady=(8, 0))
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

    def pick(self):
        d = filedialog.askdirectory(title="选择要上传的文件夹")
        if not d:
            return
        self.src = os.path.normpath(d)
        self.name.set(os.path.basename(self.src))
        self.src_label.configure(text=self.src)
        if not self.src_label.winfo_ismapped():
            self.src_label.pack(fill="x", pady=(8, 0))
        self.btn_run.configure(state="normal")
        self.count_txt.set("正在统计…")
        self.app.set_status("文件夹已选择（源目录只读，不会改名或移动任何文件）")
        threading.Thread(target=self._scan, daemon=True).start()
        threading.Thread(target=self._check_broken, args=(self.src,), daemon=True).start()

    def _check_broken(self, path):
        bad = scan_broken(path)
        if not bad:
            return
        self.after(0, lambda: self.app.log(f"[警告] 发现 {len(bad)} 个疑似被“改名”损坏的文件（.safe 里仍是密文）："))
        for b in bad[:20]:
            self.after(0, lambda b=b: self.app.log(f"        {b}"))
        self.after(0, lambda: self.app.set_status(
            f"⚠ 发现 {len(bad)} 个损坏文件，建议用 git 恢复；转换时它们会读不出明文"))

    def _scan(self):
        n, total = scan_tree(self.src)
        self.after(0, lambda: self.count_txt.set(f"{n} 个文件 · {human_size(total)}"))

    def start(self):
        if self.busy or not self.src:
            return
        name = (self.name.get() or os.path.basename(self.src)).strip()
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.busy = True
        self.btn_pick.configure(state="disabled")
        self.btn_run.configure(state="disabled")
        self.app.set_status("正在转换，请稍候…")
        self.bar.pack(fill="x", pady=(12, 0))
        self.bar.start(12)
        threading.Thread(target=self._work, args=(self.src, name), daemon=True).start()

    def _work(self, src, name):
        report = os.path.join(TEMP, "_upload_report.json")
        if os.path.exists(report):
            try:
                os.remove(report)
            except OSError:
                pass
        before = snapshot_tree(src)
        try:
            code, _ = run_ps(f"& '{q(PS1)}' -Source '{q(src)}' -Name '{q(name)}' -Report '{q(report)}'",
                             on_line=lambda l: self.after(0, self.app.log, l))
        except Exception as e:
            self.after(0, self._fail, f"调用脚本失败：{e}")
            return
        changed = snapshot_changes(before, snapshot_tree(src))
        if changed:
            detail = "\n".join(f"  {k} {v}" for k, v in changed[:10])
            self.after(0, self._fail,
                       "源目录在转换过程中发生变化（工具本身只读，不应发生）：\n" + detail)
            return
        data = None
        if os.path.exists(report):
            try:
                with open(report, encoding="utf-8-sig") as f:
                    data = json.load(f)
            except Exception:
                data = None
        if data is None:
            self.after(0, self._fail, f"没有拿到校验报告（exit={code}）")
            return
        self.after(0, self._done, data)

    def _reset(self):
        self.busy = False
        self.bar.stop()
        self.bar.pack_forget()
        self.btn_pick.configure(state="normal")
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
        total, failed = data.get("total", 0), data.get("failed", 0)
        if data.get("ok"):
            self.badge3.configure(bg=OK)
            for b in (self.btn_copy, self.btn_open, self.btn_clean):
                b.configure(state="normal")
            self.app.copy(dest, hint=f"✔ {total} 个文件已转明文，路径已复制")
        else:
            self.badge3.configure(bg=BAD)
            self.app.set_status(f"✘ 有 {failed} 个文件校验失败，先别上传")
            for b in (self.btn_open, self.btn_clean):
                b.configure(state="normal")
            messagebox.showwarning("校验未全部通过", f"有 {failed} 个文件没通过，请看红色行和日志。")

    def open_dest(self):
        p = self.path_txt.get()
        if p and os.path.isdir(p):
            os.startfile(p)

    def clean(self):
        name = (self.name.get() or "").strip()
        p = self.path_txt.get()
        if not name or not p or p == "尚未生成":
            return
        if not messagebox.askyesno("确认清理", f"删除中转目录和明文副本？\n{p}"):
            return
        try:
            run_ps(f"& '{q(PS1)}' -Clean -Name '{q(name)}'", on_line=lambda l: self.app.log(l))
        except Exception as e:
            self.app.log(f"[清理失败] {e}")
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.path_txt.set("尚未生成")
        self.badge3.configure(bg="#cbd5e1")
        for b in (self.btn_copy, self.btn_open, self.btn_clean):
            b.configure(state="disabled")
        self.app.set_status("已清理，明文副本已删除")


# ---------------- 模式二：AI 工作区 ----------------
class RootPicker(tk.Toplevel):
    """选择工作区根目录：只允许落盘为明文的目录。"""

    def __init__(self, app, current, on_pick):
        super().__init__(app)
        self.title("选择工作区位置")
        self.configure(bg=BG)
        self.transient(app)
        self.grab_set()
        self.on_pick = on_pick
        self.results = {}
        self.rows = []
        s = getattr(app, "s", 1.0)
        self.geometry(f"{int(800 * s)}x{int(480 * s)}")

        tk.Label(self, text="只有「落盘是明文」的目录能用；否则 AI 在那里读到的还是密文",
                 bg=BG, fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=16, pady=(12, 8))

        wrap = tk.Frame(self, bg=BG)
        wrap.pack(fill="both", expand=True, padx=16)
        self.tree = ttk.Treeview(wrap, columns=("dir", "state"), show="headings", height=9)
        self.tree.heading("dir", text="目录")
        self.tree.heading("state", text="检测结果")
        self.tree.column("dir", anchor="w", width=540, stretch=True)
        self.tree.column("state", anchor="center", width=170, stretch=False)
        vs = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        self.tree.tag_configure("ok", foreground=OK)
        self.tree.tag_configure("bad", foreground=BAD)

        btns = tk.Frame(self, bg=BG)
        btns.pack(fill="x", padx=16, pady=12)
        ttk.Button(btns, text="浏览其他文件夹…", style="Ghost.TButton",
                   command=self.add_custom).pack(side="left")
        ttk.Button(btns, text="重新检测", style="Ghost.TButton",
                   command=self.recheck).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="取消", style="Ghost.TButton",
                   command=self.destroy).pack(side="right")
        ttk.Button(btns, text="使用选中目录", style="Primary.TButton",
                   command=self.use_selected).pack(side="right", padx=(0, 8))

        self.cands = []
        for c in (current,
                  os.path.join(TEMP, "明文工作区"),
                  os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp", "明文工作区"),
                  r"D:\明文工作区",
                  r"D:\codex\明文工作区"):
            if not c:
                continue
            c = os.path.normpath(c)
            if c not in self.cands:
                self.cands.append(c)
        self.recheck()

    def recheck(self):
        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self.rows = []
        for c in self.cands:
            iid = self.tree.insert("", "end", values=(c, "检测中…"))
            self.rows.append((iid, c))
        threading.Thread(target=self._probe_all, daemon=True).start()

    def _probe_all(self):
        for iid, c in list(self.rows):
            ok = probe_plain(c)
            self.after(0, self._set_row, iid, c, ok)

    def _set_row(self, iid, c, ok):
        self.results[c] = ok
        try:
            self.tree.item(iid, values=(c, "明文可用 ✓" if ok else "会被加密 ✗"),
                           tags=("ok" if ok else "bad",))
        except tk.TclError:
            pass

    def add_custom(self):
        d = filedialog.askdirectory(title="选择要把工作区放在哪里")
        if not d:
            return
        d = os.path.normpath(d)
        if d not in self.cands:
            self.cands.append(d)
        self.recheck()

    def use_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("先选一个", "请在上表中选中一个目录。")
            return
        c = self.tree.item(sel[0], "values")[0]
        if not self.results.get(c):
            messagebox.showwarning("这个目录不行",
                                   "该目录落盘仍会被加密，AI 在那里读到的是密文。\n请换一个目录。")
            return
        self.on_pick(c)
        self.destroy()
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
        root_row = tk.Frame(col2, bg=CARD)
        root_row.pack(fill="x", pady=(0, 8))
        tk.Label(root_row, text="工作区位置：", bg=CARD, fg=MUTED, font=(FONT, 9)).pack(side="left")
        self.root_var = tk.StringVar(value=work_root())
        tk.Label(root_row, textvariable=self.root_var, bg=CARD, fg=INK, font=("Consolas", 9),
                 anchor="w", justify="left").pack(side="left", fill="x", expand=True)
        ttk.Button(root_row, text="更换…", style="Ghost.TButton",
                   command=self.pick_root).pack(side="left", padx=(8, 0))
        self.root_state = tk.StringVar(value="")
        self.lbl_state = tk.Label(root_row, textvariable=self.root_state, bg=CARD, fg=MUTED,
                                  font=(FONT, 9))
        self.lbl_state.pack(side="left", padx=(8, 0))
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
        self.ws = os.path.join(self.root_var.get() or work_root(), os.path.basename(self.repo) or "workspace")
        self.app.set_status("仓库已选择（仓库只读，工作区在 TEMP 里另行生成）")
        threading.Thread(target=self._scan, daemon=True).start()
        threading.Thread(target=self._check_broken, args=(self.repo,), daemon=True).start()

    def _check_broken(self, path):
        bad = scan_broken(path)
        if not bad:
            return
        self.after(0, lambda: self.app.log(f"[警告] 发现 {len(bad)} 个疑似被“改名”损坏的文件（.safe 里仍是密文）："))
        for b in bad[:20]:
            self.after(0, lambda b=b: self.app.log(f"        {b}"))
        self.after(0, lambda: self.app.set_status(
            f"⚠ 发现 {len(bad)} 个损坏文件，建议用 git 恢复；其余文件可正常转换"))

    def _scan(self):
        n, total = scan_tree(self.repo)
        self.after(0, lambda: self.repo_info.set(f"{n} 个文件 · {human_size(total)}"))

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
        before = snapshot_tree(repo)
        try:
            code, _ = run_ps(
                f"& '{q(PS1)}' -Source '{q(repo)}' -Name '{q(name)}' -Dest '{q(ws)}' -Report '{q(report)}'",
                on_line=lambda l: self.after(0, self.app.log, l))
        except Exception as e:
            self.after(0, self._build_fail, f"调用脚本失败：{e}")
            return
        changed = snapshot_changes(before, snapshot_tree(repo))
        if changed:
            detail = "\n".join(f"  {k} {v}" for k, v in changed[:10])
            self.after(0, self._build_fail,
                       "仓库目录在生成工作区时发生变化（工具本身只读，不应发生）：\n" + detail)
            return
        data = None
        if os.path.exists(report):
            try:
                with open(report, encoding="utf-8-sig") as f:
                    data = json.load(f)
            except Exception:
                data = None
        if data is None:
            self.after(0, self._build_fail, f"没有拿到校验报告（exit={code}）")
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
        for b in (self.btn_ws_open, self.btn_ws_copy, self.btn_prompt, self.btn_diff):
            b.configure(state="normal")
        self.btn_write.configure(state="disabled")
        self.diff = ([], [], [])
        self.tree.delete(*self.tree.get_children())
        self.empty.place(relx=0.5, rely=0.45, anchor="center")
        self.diff_txt.set("工作区已就绪，可以交给 AI 修改了")
        self.app.copy(self.ws, hint=f"✔ {total} 个文件已转为明文，工作区路径已复制")
        self.app.log(f"[工作区] {self.ws}")

    def pick_root(self):
        RootPicker(self.app, self.root_var.get(), self._set_root)

    def _set_root(self, path):
        self.root_var.set(path)
        save_settings({"workspace_root": path})
        base = os.path.basename(self.repo) if self.repo else "workspace"
        self.ws = os.path.join(path, base)
        self.app.set_status(f"工作区位置已设为 {path}（已保存，下次启动仍生效）")
        self.check_root()

    def check_root(self):
        """自检：这个目录现在还能不能留下明文（防止策略变严后还在用）。"""
        path = self.root_var.get()
        self.root_state.set("· 检测中…")
        self.lbl_state.configure(fg=MUTED)

        def apply(ok):
            if ok:
                self.root_state.set("· 明文可用 ✓")
                self.lbl_state.configure(fg=OK)
                self.app.set_status(f"工作区自检通过：{path} 可留明文")
            else:
                self.root_state.set("· 会被加密 ✗ 请更换")
                self.lbl_state.configure(fg=BAD)
                self.app.set_status("⚠ 工作区目录已不可用（加密策略可能变了），请点「更换…」换一个目录")
                self.app.log("[自检失败] 该目录落盘已被加密：" + path)

        def work():
            ok = probe_plain(path)
            self.after(0, apply, ok)

        threading.Thread(target=work, daemon=True).start()

    def open_ws(self):
        if self.ws and os.path.isdir(self.ws):
            os.startfile(self.ws)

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
        ok, err = 0, []
        for rel in todo:
            sp = os.path.join(self.ws, rel)
            tp = os.path.join(self.repo, rel)
            try:
                os.makedirs(os.path.dirname(tp), exist_ok=True) if os.path.dirname(tp) else None
                data = open(sp, "rb").read()
                with open(tp, "wb") as f:
                    f.write(data)          # 写入受控扩展名 -> 驱动自动加密
                if open(tp, "rb").read() != data:
                    err.append(rel)
                else:
                    ok += 1
            except Exception as e:
                err.append(f"{rel} ({e})")
        removed = 0
        for rel in to_delete:
            try:
                os.remove(os.path.join(self.repo, rel))
                removed += 1
            except Exception as e:
                err.append(f"{rel} ({e})")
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
        print("tools:", TOOLS)
        print("ps1:", os.path.isfile(PS1))
        print("upload root:", UPLOAD_ROOT)
        print("work root:", WORK_ROOT)
        raise SystemExit(0)
    App().mainloop()
