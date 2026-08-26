"""Dependency-file parsers.

Each parser turns a project's dependency file into a list of (ecosystem, name, version)
tuples that OSV.dev understands. We only report packages with a known exact version,
because OSV needs a version to give a precise answer.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

Package = tuple[str, str, str]   # (ecosystem, name, version)


def parse_file(path: Path) -> list[Package]:
    """Dispatch to the right parser based on the file name."""
    name = path.name.lower()
    text = path.read_text(encoding="utf-8", errors="ignore")
    if name == "requirements.txt" or name.endswith(".requirements.txt"):
        return parse_requirements(text)
    if name == "package-lock.json":
        return parse_package_lock(text)
    if name == "package.json":
        return parse_package_json(text)
    if name == "poetry.lock":
        return parse_poetry_lock(text)
    if name in ("pipfile.lock",):
        return parse_pipfile_lock(text)
    if name == "go.mod":
        return parse_go_mod(text)
    raise ValueError(f"unsupported dependency file: {path.name}")


SUPPORTED = ["requirements.txt", "package-lock.json", "package.json",
             "poetry.lock", "Pipfile.lock", "go.mod"]


# ---------------------------------------------------------------- Python

def parse_requirements(text: str) -> list[Package]:
    out: list[Package] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        # only exact pins (name==version) can be checked precisely
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2)))
    return out


def parse_poetry_lock(text: str) -> list[Package]:
    out: list[Package] = []
    name = version = None
    for line in text.splitlines():
        line = line.strip()
        if line == "[[package]]":
            name = version = None
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            version = line.split("=", 1)[1].strip().strip('"')
            if name and version:
                out.append(("PyPI", name, version))
                name = version = None
    return out


def parse_pipfile_lock(text: str) -> list[Package]:
    out: list[Package] = []
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, meta in data.get(section, {}).items():
            ver = str(meta.get("version", "")).lstrip("=")
            if ver:
                out.append(("PyPI", name, ver))
    return out


# ---------------------------------------------------------------- npm

def parse_package_lock(text: str) -> list[Package]:
    out: list[Package] = []
    data = json.loads(text)
    # lockfile v2/v3: "packages" map; v1: "dependencies"
    packages = data.get("packages")
    if packages:
        for path, meta in packages.items():
            if not path:                     # root project itself
                continue
            name = path.split("node_modules/")[-1]
            ver = meta.get("version")
            if name and ver:
                out.append(("npm", name, ver))
        return out

    def walk(deps: dict) -> None:
        for name, meta in deps.items():
            ver = meta.get("version")
            if ver:
                out.append(("npm", name, ver))
            if "dependencies" in meta:
                walk(meta["dependencies"])
    walk(data.get("dependencies", {}))
    return out


def parse_package_json(text: str) -> list[Package]:
    """Only usable when versions are exact; ranges like ^1.2.0 are skipped."""
    out: list[Package] = []
    data = json.loads(text)
    for field in ("dependencies", "devDependencies"):
        for name, spec in data.get(field, {}).items():
            m = re.match(r"^\s*=?\s*(\d+\.\d+\.\d+)", str(spec))
            if m:
                out.append(("npm", name, m.group(1)))
    return out


# ---------------------------------------------------------------- Go

def parse_go_mod(text: str) -> list[Package]:
    out: list[Package] = []
    in_block = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        m = re.match(r"^(?:require\s+)?([\w./\-]+)\s+v([\w.\-]+)", line)
        if m and "/" in m.group(1):
            out.append(("Go", m.group(1), m.group(2)))
    return out
