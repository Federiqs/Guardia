"""Prints the licenses of everything that ends up inside the programs.

Reads only what cargo already downloaded. Some packages declare a license but do
not include its text: the standard text is added for them. Fails if there is a
package for which that is not possible, so that nothing is left out silently.
"""

import json
import pathlib
import subprocess
import sys

TARGETS = ["aarch64-apple-darwin", "x86_64-apple-darwin"]
NAMES = ("license", "licence", "copying", "copyright", "notice", "unlicense", "ofl", "ufl")

MIT = """MIT License

Copyright (c) {holder}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def metadata():
    filters = [arg for t in TARGETS for arg in ("--filter-platform", t)]
    command = ["cargo", "metadata", "--format-version", "1", "--locked", *filters]
    return json.loads(subprocess.run(command, check=True, capture_output=True).stdout)


def shipped(meta):
    """Our packages and what they need when running or building, not testing."""
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo, seen = list(meta["workspace_members"]), set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    return seen - set(meta["workspace_members"])


def license_files(package):
    folder = pathlib.Path(package["manifest_path"]).parent
    found = {p for p in folder.rglob("*") if p.is_file() and p.name.lower().startswith(NAMES)}
    found = {p for p in found if p.suffix.lower() in ("", ".txt", ".md", ".apache", ".mit")}
    if package.get("license_file"):
        found.add(folder / package["license_file"])
    return sorted(found)


def main():
    meta = metadata()
    wanted = shipped(meta)
    packages = [p for p in meta["packages"] if p["id"] in wanted]
    texts, apache, missing = {}, [], []
    print("guardia includes the following packages.\n")
    for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
        name, declared = f"{p['name']} {p['version']}", p.get("license") or ""
        print(f"{name}: {declared or 'see text below'}")
        print(f"    {p.get('repository') or 'https://crates.io/crates/' + p['name']}")
        files = license_files(p)
        for f in files:
            text = f.read_text(encoding="utf-8", errors="replace").strip()
            texts.setdefault(text, []).append(name)
        if files:
            continue
        if "MIT" in declared:
            authors = ", ".join(a.split(" <")[0] for a in p["authors"])
            holder = authors or f"the {p['name']} contributors"
            texts.setdefault(MIT.format(holder=holder), []).append(name)
        elif "Apache-2.0" in declared:
            apache.append(name)
        else:
            missing.append(name)
    if apache:
        is_apache = lambda t: "Apache License" in t[:200] and "END OF TERMS AND CONDITIONS" in t
        full = next((t for t in texts if is_apache(t)), None)
        if full:
            texts[full] += apache
        else:
            missing += apache
    for text, users in sorted(texts.items(), key=lambda t: t[1]):
        print("\n" + "=" * 78 + "\n" + ", ".join(sorted(set(users))) + "\n" + "=" * 78 + "\n")
        print(text)
    if missing:
        sys.exit("no license text for: " + ", ".join(missing))


main()
