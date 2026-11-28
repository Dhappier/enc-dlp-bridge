# encoding=utf-8
"""
把源目录里的文件，转换出一份「未加密的明文副本」到临时目录。

原理（实测于 TSD / TEC 文档透明加密客户端）：
  1. 加密是按【扩展名】判定的：.py/.cpp/.doc 等受控，.safe/.bin/.txt 不受控；
  2. 授权进程（python.exe / Code.exe / git.exe）读受控文件时，驱动透明解密 -> 拿到明文；
     但同一个进程若直接写受控扩展名，驱动会强制加密；
  3. 因此：先写成不受控扩展名（.safe），落在磁盘上就是明文；
  4. 再由 PowerShell（非授权进程）改名成原名，改名只动元数据、不重写内容 -> 保持明文。

重要：直接给受控文件“改名”成 .safe 不会解密（还会让文件再也读不出来），
      必须是“读取后另存为”，本脚本做的就是这个“另存为”。

因此：python 负责"读明文 + 写 .safe"，PowerShell 负责"改名 + 校验"。
"""
import argparse
import hashlib
import json
import os
import sys

CHUNK = 1024 * 1024
SUFFIX = ".safe"

# 这些目录不参与转换：版本库元数据、依赖、缓存，体积大且与"给 AI 读"无关
SKIP_DIRS = {".git", ".svn", ".hg", ".idea", ".vs", "__pycache__", "node_modules",
             ".venv", "venv", "env", ".mypy_cache", ".pytest_cache", "dist", "build"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--include-git", action="store_true")
    args = ap.parse_args()

    src = os.path.abspath(args.src)
    dst = os.path.abspath(args.dst)
    if not os.path.isdir(src):
        print(f"源目录不存在: {src}", file=sys.stderr)
        return 2
    os.makedirs(dst, exist_ok=True)

    skip = set() if args.include_git else SKIP_DIRS
    items, skipped = [], []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip]
        rel = os.path.relpath(root, src)
        target_dir = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(target_dir, exist_ok=True)
        for name in files:
            s = os.path.join(root, name)
            tmp = os.path.join(target_dir, name + SUFFIX)
            try:
                h = hashlib.sha256()
                with open(s, "rb") as fi, open(tmp, "wb") as fo:
                    while True:
                        b = fi.read(CHUNK)
                        if not b:
                            break
                        h.update(b)
                        fo.write(b)
                items.append({
                    "bin": tmp,
                    "final": os.path.join(target_dir, name),
                    "rel": os.path.join(rel, name) if rel != "." else name,
                    "sha256": h.hexdigest(),
                    "size": os.path.getsize(s),
                })
            except Exception as e:
                skipped.append({"file": s, "error": str(e)})

    with open(args.manifest, "w", encoding="utf-8") as f:
        json.dump({"items": items, "skipped": skipped}, f, ensure_ascii=False, indent=1)

    print(f"staged={len(items)} skipped={len(skipped)}")
    for s in skipped:
        print(f"  SKIP {s['file']}: {s['error']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
