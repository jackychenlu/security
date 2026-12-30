"""列出 aegis 執行檔裡用到的第三方套件與授權全文，隨下載檔一起附上。

用法：python .github/third-party-licenses.py > THIRD-PARTY-LICENSES.txt
"""

import json
import subprocess
import sys
from pathlib import Path

TARGET = "x86_64-pc-windows-msvc"
NAMES = ("license", "licence", "copying", "notice", "copyright", "unlicense")


def license_files(package):
    root = Path(package["manifest_path"]).parent
    found = [p for p in sorted(root.iterdir()) if p.is_file() and p.name.lower().startswith(NAMES)]
    # egui 內建字型的授權放在字型旁邊
    found += [p for p in sorted(root.glob("fonts/*")) if p.suffix.lower() in (".txt", ".md")]
    return found


def main():
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", TARGET]
        )
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    # 只走一般相依，不含測試和編譯工具
    todo, seen = list(meta["workspace_members"]), set()
    while todo:
        node = todo.pop()
        if node in seen:
            continue
        seen.add(node)
        todo += [d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    used = sorted(
        (packages[i] for i in seen if i not in meta["workspace_members"]), key=lambda p: (p["name"], p["version"])
    )

    rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
    print("Aegis contains the following open source software.\n")
    print("Rust standard library: MIT OR Apache-2.0, https://github.com/rust-lang/rust")
    texts = {}
    for name in ("COPYRIGHT", "LICENSE-MIT", "LICENSE-APACHE"):
        for path in sorted(rust.glob(f"{name}*"))[:1]:
            texts.setdefault(path.read_text(encoding="utf-8", errors="replace").strip(), []).append("Rust")
    for p in used:
        label = f'{p["name"]} {p["version"]}'
        print(f'{label}: {p["license"] or "see below"}, {p["repository"] or "https://crates.io/crates/" + p["name"]}')
        for path in license_files(p):
            text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip()
            texts.setdefault(text, []).append(label)
    for text, labels in texts.items():
        print("\n" + "=" * 80)
        print(", ".join(dict.fromkeys(labels)))
        print("=" * 80 + "\n")
        print(text)

    kinds = {}
    for p in used:
        kinds[p["license"]] = kinds.get(p["license"], 0) + 1
    for kind, count in sorted(kinds.items(), key=lambda k: -k[1]):
        print(f"{count:4} {kind}", file=sys.stderr)


main()
