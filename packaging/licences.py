#!/usr/bin/env python3
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

"""Prints the licences of Wardeon and of everything compiled into a program.

    packaging/licences.py wardeon-agent
    packaging/licences.py wardeon-hub CONSOLE

CONSOLE is the list of packages in the console, which its build writes to the
file WARDEON_CONSOLE_PARTS names. What is found is read from the sources that
were built, not from a list somebody has to keep. A part without the text of
its licence, or with a licence not in ALLOWED, is an error: nobody has looked
at it yet.
"""

import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = {
    "0BSD", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "CC0-1.0", "ISC", "MIT", "MIT-0", "Unicode-3.0", "Unlicense", "Zlib",
}
# In the sources of a part, but not in what is built from them: programs,
# tests and packaging that come with a C library.
NOT_BUILT = {"benches", "contrib", "examples", "fuzz", "node_modules", "programs", "target", "tests"}
# What the build of the console puts in it without it being an import.
CONSOLE_TOOLS = ["rolldown", "tailwindcss", "vite", "vite-plugin-pwa", "workbox-core", "workbox-precaching",
                 "workbox-routing"]
TEXT = re.compile(r"(?i)^(licen[cs]e|copying|copyright|notice|unlicen[cs]e)")


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def allowed(licence):
    """Whether one of each choice the SPDX expression gives is allowed."""
    words = re.sub(r"\b(AND|OR)\b|[()]", "\n", licence).split("\n")
    names = {w.strip() for w in words} - {""}
    if names <= ALLOWED:
        return True
    return " AND " not in licence and "(" not in licence and bool(names & ALLOWED)


def chosen(licence, texts):
    """Of a part that may be used under MIT or something else, the texts of MIT."""
    if " OR " in licence and " AND " not in licence and "MIT" in re.split(r" OR ", licence):
        return [t for t in texts if "MIT" in t[0].upper()] or texts
    return texts


def texts_in(folder):
    found = []
    for at, folders, files in os.walk(folder):
        folders[:] = sorted(f for f in folders if f not in NOT_BUILT and not f.startswith("."))
        names = sorted(f for f in files if TEXT.match(f))
        # zstd may be used under the BSD licence, in LICENSE, or the GPL, in COPYING.
        if "LICENSE" in names and "COPYING" in names:
            names.remove("COPYING")
        found += [(f, (Path(at) / f).read_text(encoding="utf-8", errors="replace")) for f in names]
    return found


def texts_of_crate(package):
    folder = Path(package["manifest_path"]).parent
    found = texts_in(folder)
    # In a repository of many crates the text is often at the top only.
    while not found and not (folder / ".git").exists() and "checkouts" in folder.parent.parts:
        folder = folder.parent
        found = [(f.name, f.read_text(encoding="utf-8")) for f in sorted(folder.iterdir()) if TEXT.match(f.name)]
    # TalusDB says in Cargo.toml that it is under MIT, but has no text of it.
    # Its copyright is that of Wardeon, so that text is the one that applies.
    if not found and package["repository"] == "https://github.com/gsoultan/talusdb":
        found = [("LICENSE-MIT", (ROOT / "LICENSE").read_text(encoding="utf-8"))]
    return found


def crates(program):
    # Both programs are built by one call of cargo, so asked about together,
    # but on Windows there is only the agent.
    programs = ["-p", "wardeon-agent"] if os.name == "nt" else ["-p", "wardeon-hub", "-p", "wardeon-agent"]
    tree = run("cargo", "tree", "--locked", *programs, "--edges", "normal",
               "--prefix", "depth", "--no-dedupe", "--format", " {p}")
    wanted, inside = set(), False
    for line in filter(None, tree.splitlines()):
        depth, name, version = line.split()[:3]
        if depth == "0":
            inside = name == program
        elif inside:
            wanted.add((name, version.removeprefix("v")))
    if not wanted:
        sys.exit(f"licences: cargo knows no {program}")
    packages = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))["packages"]
    for p in packages:
        if (p["name"], p["version"]) in wanted and not p["name"].startswith("wardeon-"):
            yield p["name"], p["version"], p["license"] or "", p["repository"] or "", texts_of_crate(p)


def standard_library():
    """Rust's own, which has its notices in one page for all systems there are."""
    sysroot = Path(run("rustc", "--print", "sysroot").strip())
    host = re.search(r"^host: (.*)$", run("rustc", "-vV"), re.M).group(1)
    version = re.search(r"^release: (.*)$", run("rustc", "-vV"), re.M).group(1)
    docs = sysroot / "share/doc/rust"
    page = (docs / "COPYRIGHT-library.html").read_text(encoding="utf-8")
    own, others = page.split('id="out-of-tree-dependencies"')
    texts = [(n, (docs / "licenses" / f"{n}.txt").read_text(encoding="utf-8"))
             for n in ("MIT", "Apache-2.0", "LLVM-exception", "BSD-2-Clause", "Unicode-3.0")]
    holders = sorted({html.unescape(c).strip() for c in re.findall(r"<b>Copyright:</b>(.*?)</p>", own, re.S)})
    texts.insert(0, ("COPYRIGHT", "The Rust Standard Library. Copyright:\n\n" + "\n".join(holders)))
    yield ("Rust standard library", version, "(MIT OR Apache-2.0) AND Apache-2.0 WITH LLVM-exception AND BSD-2-Clause "
           "AND Unicode-3.0", "https://github.com/rust-lang/rust", texts)

    built = {re.match(r"lib(.+)-[0-9a-f]+\.rlib$", f.name).group(1)
             for f in (sysroot / "lib/rustlib" / host / "lib").glob("lib*.rlib")}
    found = 0
    for part in others.split("<h3>")[1:]:
        name, version = re.match(r"\W*([\w-]+?)-(\d[^<]*)</h3>", part).groups()
        if name.replace("-", "_") not in built:
            continue
        found += 1
        licence = html.unescape(re.search(r"<b>License:</b>(.*?)</p>", part, re.S).group(1)).strip()
        notices = re.findall(r"<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>", part, re.S)
        yield name, version, licence, f"https://crates.io/crates/{name}", [(n, html.unescape(t)) for n, t in notices]
    if not found:
        sys.exit("licences: none of the crates in Rust's standard library was found in its notices")


def heads(folder):
    """What the files of a package say above their code, for one without a file
    that has its licence: who holds the copyright, and under what terms."""
    found = {}
    for f in sorted(folder.rglob("*.js")):
        lines = []
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.startswith("//"):
                break
            lines.append(line[2:].removeprefix(" "))
        if "Copyright" in "".join(lines):
            found["\n".join(lines)] = "COPYRIGHT"
    apache = Path(run("rustc", "--print", "sysroot").strip()) / "share/doc/rust/licenses/Apache-2.0.txt"
    return [(n, t) for t, n in found.items()] + [("LICENSE-APACHE", apache.read_text(encoding="utf-8"))]


def console(parts):
    names = set(Path(parts).read_text(encoding="utf-8").split())
    if "react" not in names:
        sys.exit(f"licences: {parts} does not list what is in the console")
    for name in sorted(names | set(CONSOLE_TOOLS)):
        folder = ROOT / "ui/node_modules" / name
        p = json.loads((folder / "package.json").read_text(encoding="utf-8"))
        where = p.get("repository") or p.get("homepage") or ""
        where = where if isinstance(where, str) else where.get("url", "")
        licence = p.get("license", "")
        texts = texts_in(folder) or ("Apache-2.0" in licence and heads(folder))
        # A copy of a package inside another has the path to it as its name.
        yield name.split("node_modules/")[-1], p["version"], licence, where.removeprefix("git+"), texts


def main():
    # Some of who holds a copyright has letters that Windows would not write.
    sys.stdout.reconfigure(encoding="utf-8")
    program, *more = sys.argv[1:]
    groups = [("Rust crates", crates(program)), ("The Rust standard library", standard_library())]
    if more:
        groups.append(("The console", console(more[0])))

    wrong, lists, numbers = [], [], {}
    for title, parts in groups:
        lines = []
        for name, version, licence, where, texts in sorted(parts, key=lambda p: p[0].lower()):
            # Older crates write a choice as MIT/Apache-2.0.
            licence = re.sub(r"\s*/\s*", " OR ", licence)
            if not allowed(licence):
                wrong.append(f"{name} {version} is under {licence or 'no licence'}, which nobody has looked at")
            if not texts:
                wrong.append(f"{name} {version} comes without the text of its licence")
            used = []
            for _, text in chosen(licence, texts):
                text = "\n".join(line.rstrip() for line in text.strip("\n").splitlines()).strip("\n")
                used.append(numbers.setdefault(text, len(numbers) + 1))
            lines.append(f"{name} {version}\n    {licence}; text {', '.join(map(str, sorted(set(used))))}\n    {where}")
        lists.append(f"{title}\n{'-' * len(title)}\n\n" + "\n".join(lines))
    if wrong:
        sys.exit("\n".join(f"licences: {w}" for w in wrong))

    print((ROOT / "LICENSE").read_text(encoding="utf-8").rstrip())
    print(f"\n\n{program} also contains what is listed here, each under its own licence. The\n"
          "numbers are those of the texts that follow the list.\n")
    print("\n\n".join(lists))
    for text, number in numbers.items():
        print(f"\n\n{'=' * 78}\nText {number}\n{'=' * 78}\n\n{text}")


main()
