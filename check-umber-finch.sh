#!/usr/bin/env bash
# Read-only, offline Claude Desktop Umber Finch detector for Linux.
# Requires Bash and Python 3 (standard library only).
# Source of indicators: https://github.com/LiteLoaderCC/LiteloaderCC
# No account data, network requests, application launch, or modifications.
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' 'INCONCLUSIVE: Python 3 is required.' >&2
    exit 3
fi
exec python3 -I -B - "$@" <<'PYTHON'
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path

VERSION = "2.1"
PAYLOAD = "umber-finch.bin"
# Published by LiteLoaderCC in lab/reports/umber-finch-re/README.md.
KNOWN_HASHES = {
    "141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429":
        "Windows 19.39161.4 (published fingerprint)",
}
KNOWN_SIZES = {191337}
# The flag and API name are weak indicators; neither proves payload presence.
STRONG = ("umber-finch.bin", "umber-finch", "umberFinch", "sendUmberFinch",
          "umberFinchAsk", "umberFinchStep")
WEAK = ("device_check_token", "4002574122")
SIGS = tuple(s.encode("ascii") for s in STRONG + WEAK)
OVERLAP = max(map(len, SIGS)) - 1
CHUNK = 1024 * 1024
MAX_HEADER = 64 * 1024 * 1024
CODE_EXT = {".js", ".cjs", ".mjs", ".node"}
UNSUPPORTED = {".appimage", ".deb", ".rpm", ".snap", ".flatpak", ".flatpakref",
               ".dmg", ".exe", ".zip", ".nupkg", ".tar", ".gz", ".xz", ".zst"}

def display(p):
    # Quote unusual paths without letting terminal control characters escape.
    return repr(os.fspath(p))

def read_exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise ValueError("unexpected end of file")
    return b

def digest(f, size):
    h = hashlib.sha256()
    remaining = size
    while remaining:
        b = f.read(min(CHUNK, remaining))
        if not b:
            raise ValueError("truncated payload")
        h.update(b)
        remaining -= len(b)
    return h.hexdigest()

def markers(f):
    found, tail = set(), b""
    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            return sorted(x.decode("ascii") for x in found)
        data = tail + chunk
        for sig in SIGS:
            if sig not in found and sig in data:
                found.add(sig)
        tail = data[-OVERLAP:]

def candidate(path):
    name = path.name.lower()
    return (name == PAYLOAD or path.suffix.lower() in
            (CODE_EXT | UNSUPPORTED | {".asar", ".bin"}))

def is_claude_name(name):
    low = name.lower()
    return "claude" in low and not any(x in low for x in
        ("claude-code", "claude_code", "claudecode"))

class Scan:
    def __init__(self, nix_store=Path("/nix/store")):
        self.nix_store = nix_store.expanduser().resolve()
        self.nix_paths = {}
        self.payloads, self.references, self.errors = [], [], []
        self.visited_files, self.visited_dirs = set(), set()
        self.targets, self.packages = [], []
        self.archives = self.code_files = self.binary_files = 0

    def error(self, path, detail):
        item = {"path": os.fspath(path), "detail": str(detail)}
        if item not in self.errors:
            self.errors.append(item)

    def report_payload(self, location, size, sha):
        item = {"path": location, "bytes": size, "sha256": sha,
                "known_fingerprint": KNOWN_HASHES.get(sha)}
        if item not in self.payloads:
            self.payloads.append(item)

    def scan_markers(self, f, path):
        hits = markers(f)
        if hits:
            self.references.append({"path": str(path),
                "strong": [x for x in hits if x in STRONG],
                "weak": [x for x in hits if x in WEAK]})

    def scan_payload_file(self, path, required_size=None, named=True):
        with path.open("rb") as f:
            size = os.fstat(f.fileno()).st_size
            if size == 0:
                raise ValueError("empty payload candidate")
            if required_size is not None and size != required_size:
                raise ValueError("unpacked payload size differs from ASAR index")
            sha = digest(f, size)
            if named or sha in KNOWN_HASHES:
                self.report_payload(str(path), size, sha)

    def inspect_index(self, f, archive, file_size):
        # Electron ASAR: size Pickle (8 bytes), header Pickle (JSON + padding),
        # then packed data. Offsets in the index are relative to packed data.
        payload_size, header_size = struct.unpack("<II", read_exact(f, 8))
        if payload_size != 4 or not 8 <= header_size <= MAX_HEADER:
            raise ValueError("invalid or oversized ASAR header")
        if header_size % 4 or 8 + header_size > file_size:
            raise ValueError("truncated or misaligned ASAR header")
        header = read_exact(f, header_size)
        pickle_size, json_size = struct.unpack_from("<II", header)
        if pickle_size != header_size - 4 or json_size > header_size - 8:
            raise ValueError("invalid ASAR JSON header boundaries")
        tree = json.loads(header[8:8 + json_size].decode("utf-8"))
        if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
            raise ValueError("ASAR index has no files object")
        data_start = 8 + header_size
        unpacked_root = Path(str(archive) + ".unpacked")

        def walk(files, parts=()):
            for name, entry in files.items():
                if (not isinstance(name, str) or name in ("", ".", "..")
                        or "/" in name or "\\" in name or "\x00" in name
                        or not isinstance(entry, dict)):
                    raise ValueError("unsafe or malformed ASAR index entry")
                member = parts + (name,)
                loc = str(archive) + "::" + "/".join(member)
                named = name.lower() == PAYLOAD
                if "files" in entry:
                    if not isinstance(entry["files"], dict):
                        raise ValueError("invalid ASAR directory entry")
                    walk(entry["files"], member)
                    continue
                if "link" in entry:
                    if named:
                        self.error(loc, "payload filename is an ASAR link; target not verified")
                    continue
                size = entry.get("size")
                if type(size) is not int or size < 0:
                    raise ValueError("invalid size at " + loc)
                if entry.get("unpacked"):
                    if named or size in KNOWN_SIZES or Path(name).suffix.lower() in CODE_EXT:
                        try:
                            actual = unpacked_root.joinpath(*member).resolve(strict=True)
                            if unpacked_root.resolve() not in actual.parents:
                                raise ValueError("unpacked member escapes application's directory")
                            if not actual.is_file():
                                raise ValueError("unpacked member is not a regular file")
                            if named or size in KNOWN_SIZES:
                                self.scan_payload_file(actual, size, named)
                            if Path(name).suffix.lower() in CODE_EXT:
                                if actual.stat().st_size != size:
                                    raise ValueError("unpacked code size differs from ASAR index")
                                self.scan_file(actual)
                        except (OSError, ValueError, RuntimeError) as e:
                            self.error(loc, e)
                    continue
                offset = entry.get("offset")
                # ASAR uses decimal string offsets; tolerate integer offsets.
                if type(offset) is int:
                    off = offset
                elif isinstance(offset, str) and offset.isascii() and offset.isdecimal():
                    off = int(offset)
                else:
                    raise ValueError("invalid offset at " + loc)
                if off < 0 or data_start + off + size > file_size:
                    self.error(loc, "packed member exceeds archive bounds")
                    continue
                if named or size in KNOWN_SIZES:
                    if size == 0:
                        self.error(loc, "empty payload candidate")
                        continue
                    f.seek(data_start + off)
                    sha = digest(f, size)
                    if named or sha in KNOWN_HASHES:
                        self.report_payload(loc, size, sha)
        walk(tree["files"])

    def scan_file(self, path, explicit=False):
        try:
            resolved = path.resolve(strict=True)
            st = resolved.stat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("not a regular file")
            name = path.name.lower()
            ext = path.suffix.lower()
            if not candidate(path):
                if explicit:
                    self.error(path, "unsupported file type; specify an app directory, ASAR, or binary")
                return
            # A symlink can have a meaningful payload name different from its target.
            key = (st.st_dev, st.st_ino, name == PAYLOAD)
            if key in self.visited_files:
                return
            self.visited_files.add(key)
            if ext in UNSUPPORTED:
                self.error(path, "packed installer/AppImage not inspected; pass extracted resources")
            elif name == PAYLOAD:
                self.binary_files += 1
                self.scan_payload_file(resolved)
            elif ext == ".asar":
                self.archives += 1
                with resolved.open("rb") as f:
                    before = os.fstat(f.fileno())
                    try:
                        self.inspect_index(f, resolved, before.st_size)
                    except (OSError, ValueError, RecursionError, struct.error) as e:
                        self.error(path, "ASAR index: " + str(e))
                    f.seek(0)
                    self.scan_markers(f, resolved)
                    after = os.fstat(f.fileno())
                    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                        self.error(path, "archive changed during scan; run again")
            elif ext in CODE_EXT:
                self.code_files += 1
                with resolved.open("rb") as f:
                    self.scan_markers(f, resolved)
            elif ext == ".bin":
                self.binary_files += 1
                if st.st_size in KNOWN_SIZES:
                    self.scan_payload_file(resolved, named=False)
        except (OSError, ValueError, RuntimeError) as e:
            self.error(path, e)

    def scan_path(self, path):
        try:
            root = path.expanduser().resolve(strict=True)
            if root.is_file():
                self.scan_file(path.expanduser(), explicit=True)
                return
            if not root.is_dir():
                self.error(path, "not a file or directory")
                return
            self.targets.append(str(root))
            def bad_walk(e):
                self.error(e.filename or root, e)
            for directory, dirs, files in os.walk(root, onerror=bad_walk, followlinks=False):
                base = Path(directory)
                try:
                    st = base.stat()
                except OSError as e:
                    self.error(base, e)
                    dirs[:] = []
                    continue
                key = (st.st_dev, st.st_ino)
                if key in self.visited_dirs:
                    dirs[:] = []
                    continue
                self.visited_dirs.add(key)
                for d in list(dirs):
                    if d.lower() in ("cache", "caches", "code cache", "gpucache",
                                     "crashpad", "logs", "local storage", "session storage",
                                     "indexeddb", "service worker"):
                        dirs.remove(d)
                        continue
                    p = base / d
                    if p.is_symlink():
                        dirs.remove(d)
                        # Avoid escaping an application tree via arbitrary links.
                        # Flag skipped symlinked resource folders explicitly.
                        if d.lower() in ("resources", "app", "app.asar.unpacked", "current") or (
                                self.nix_store in root.parents and d.lower() in
                                ("lib", "lib64", "share", "opt")):
                            try:
                                resolved = p.resolve(strict=True)
                                if root not in resolved.parents and resolved != root:
                                    if self.nix_store in resolved.parents:
                                        # Follow app-resource links into other immutable Nix outputs.
                                        self.scan_path(resolved)
                                    else:
                                        self.error(p, "external resource symlink; scan target with --path")
                            except (OSError, RuntimeError) as e:
                                self.error(p, e)
                for name in sorted(files):
                    p = base / name
                    if candidate(p):
                        self.scan_file(p)
        except (OSError, RuntimeError) as e:
            self.error(path, e)

    def nix_package_root(self, path):
        try:
            relative = path.resolve(strict=True).relative_to(self.nix_store)
            return self.nix_store / relative.parts[0] if relative.parts else None
        except (OSError, ValueError, RuntimeError):
            return None

    def discover_nix(self, explicit_store=False):
        # NixOS stores application files in /nix/store/<hash>-<package>.
        # No nix commands, downloads, evaluation, builds, or garbage collection.
        try:
            entries = sorted(self.nix_store.iterdir())
        except FileNotFoundError:
            if explicit_store:
                self.error(self.nix_store, "specified Nix store does not exist")
            return
        except OSError as e:
            self.error(self.nix_store, e)
            return
        home = Path.home()
        state = Path(os.environ.get("XDG_STATE_HOME") or home / ".local/state")
        profiles = [Path("/run/current-system/sw"), home / ".nix-profile",
                    state / "nix/profiles/profile",
                    Path("/nix/var/nix/profiles/default")]
        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
            profiles += [Path("/etc/profiles/per-user") / user,
                         Path("/nix/var/nix/profiles/per-user") / user / "profile"]
        except (KeyError, OSError):
            pass
        links = [p / sub / name for p in profiles for sub, names in (
                    ("bin", ("claude-desktop", "Claude", "claude-desktop-linux")),
                    ("share/applications", ("claude-desktop.desktop", "claude.desktop"))) for name in names]
        for cmd in ("claude-desktop", "Claude", "claude-desktop-linux"):
            launcher = shutil.which(cmd)
            if launcher:
                links.append(Path(launcher))
        for link in links:
            root = self.nix_package_root(link)
            if root is not None:
                self.nix_paths[str(root)] = "profile/PATH-linked"
        for entry in entries:
            # Exclude derivations, installers and Claude Code CLI, and avoid
            # recursively walking all unrelated Nix store packages.
            name = re.sub(r"^[0-9a-z]{32}-", "", entry.name.lower())
            desktop_name = any(x in name for x in (
                "claude-desktop", "claude_desktop", "claudedesktop",
                "claude-for-linux", "anthropic-claude"))
            if not desktop_name or not is_claude_name(name):
                continue
            if entry.is_dir():
                self.nix_paths.setdefault(str(entry), "store-only; may be cached or inactive")
        for path, origin in sorted(self.nix_paths.items(),
                                   key=lambda item: (item[1] != "profile/PATH-linked", item[0])):
            self.scan_path(Path(path))

    def discover(self, explicit_store=False):
        self.discover_nix(explicit_store)
        # Debian/Ubuntu package registry; no package managers are modified.
        if shutil.which("dpkg-query"):
            try:
                p = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\n",
                                    "claude-desktop"], capture_output=True, text=True, timeout=15)
                if p.returncode == 0 and p.stdout.startswith("ii"):
                    self.packages.append({"name": "claude-desktop",
                                          "version": p.stdout.strip().split("\t")[-1]})
                    listing = subprocess.run(["dpkg-query", "-L", "claude-desktop"],
                        capture_output=True, text=True, timeout=15)
                    if listing.returncode:
                        self.error("dpkg-query -L claude-desktop", listing.stderr.strip())
                    else:
                        for line in listing.stdout.splitlines():
                            path = Path(line)
                            if path.is_absolute() and candidate(path):
                                self.scan_file(path)
                elif p.returncode not in (0, 1):
                    self.error("dpkg-query", p.stderr.strip() or str(p.returncode))
            except (OSError, subprocess.SubprocessError) as e:
                self.error("dpkg-query", e)
        home = Path.home()
        # Search only Claude-named installation directories/files, not the entire
        # home folder, chat histories, caches, browser data, or unrelated /usr.
        bases = [Path(p) for p in ("/opt", "/usr/lib", "/usr/lib64", "/usr/share",
                 "/usr/local/lib", "/usr/local/share", "/snap", "/var/lib/flatpak/app")]
        bases += [home / p for p in (".local/share", ".local/lib", ".local/opt",
                   ".local/share/flatpak/app", "Applications", "Downloads")]
        for base in bases:
            try:
                entries = sorted(base.iterdir())
            except FileNotFoundError:
                continue
            except OSError as e:
                self.error(base, e)
                continue
            for entry in entries:
                if not is_claude_name(entry.name):
                    continue
                # Downloads may contain backups or stale installers. Inspect
                # only matching AppImages there, not arbitrary downloaded docs.
                if base == home / "Downloads" and entry.suffix.lower() != ".appimage":
                    continue
                if entry.is_dir() or candidate(entry):
                    self.scan_path(entry)
        # PATH may point to a manually installed or symlinked executable.
        launcher = shutil.which("claude-desktop")
        if launcher:
            try:
                real = Path(launcher).resolve(strict=True)
                root = self.nix_package_root(real)
                if root is not None:
                    self.nix_paths[str(root)] = "profile/PATH-linked"
                    self.scan_path(root)
                elif is_claude_name(real.parent.name):
                    self.scan_path(real.parent)
                elif not (self.archives or self.code_files):
                    self.error(real, "launcher found but application resources not located; use --path")
            except (OSError, RuntimeError) as e:
                self.error(launcher, e)

    def result(self):
        # Positive evidence remains useful even if another scan was incomplete.
        # An error always prevents a clean result.
        incomplete = bool(self.errors) or not (self.archives or self.code_files or self.payloads)
        if self.payloads:
            code, status = 1, "PAYLOAD_DETECTED"
        elif self.references:
            code, status = 2, "INDICATORS_DETECTED"
        elif incomplete:
            code, status = 3, "INCONCLUSIVE"
        else:
            code, status = 0, "NO_KNOWN_INDICATORS"
        return {"status": status, "exit_code": code, "scan_incomplete": incomplete,
                "packages": self.packages, "directories": sorted(set(self.targets)),
                "nix_paths": self.nix_paths,
                "archives": self.archives, "code_files": self.code_files,
                "binary_candidates": self.binary_files, "payloads": self.payloads,
                "references": self.references, "errors": self.errors,
                "scope": "Static scan of selected/discovered application files only; activity and historical collection are not assessed."}

def main():
    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(64, self.prog + ": " + message + "\n")
    parser = Parser(prog="check-umber-finch.sh", description="Offline Claude Desktop Umber Finch scanner (Linux)",
        epilog="Exit codes: 0 no known indicators in scanned files; 1 payload; 2 references only; 3 inconclusive. --path replaces auto-discovery; repeat for multiple locations.")
    parser.add_argument("--path", type=Path, action="append", default=[],
                        help="scan only this installation directory, ASAR, or payload file")
    parser.add_argument("--nix-store", type=Path, default=None,
                        help="alternate Nix store to include in auto-discovery (default /nix/store)")
    parser.add_argument("--nix-only", action="store_true",
                        help="restrict automatic discovery to Nix store and profiles")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args()
    if args.nix_only and args.path:
        parser.error("--nix-only and --path cannot be combined")
    scanner = Scan(args.nix_store or Path("/nix/store"))
    if args.path:
        for path in args.path:
            scanner.scan_path(path)
    elif args.nix_only:
        scanner.discover_nix(explicit_store=True)
    else:
        scanner.discover(explicit_store=args.nix_store is not None)
    r = scanner.result()
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=True))
    else:
        print("Claude Desktop | Umber Finch checker v" + VERSION)
        for pkg in r["packages"]:
            print("Package:", pkg["name"], pkg["version"], "(not an authenticity check)")
        for path, origin in r["nix_paths"].items():
            print("[NIX]", display(path), "-", origin)
        for item in r["payloads"]:
            print("[PAYLOAD]", display(item["path"]), "-", item["bytes"], "bytes")
            print("  SHA-256:", item["sha256"])
            print("  Fingerprint:", item["known_fingerprint"] or "not in published fingerprint list; filename-based candidate")
        for item in r["references"]:
            print("[INDICATORS]", display(item["path"]))
            if item["strong"]:
                print("  Module identifiers:", ", ".join(item["strong"]))
            if item["weak"]:
                print("  Weak/shared identifiers:", ", ".join(item["weak"]))
        for item in r["errors"]:
            print("[WARNING]", display(item["path"]), "-", repr(item["detail"]))
        print("Scanned:", r["archives"], "ASAR(s),", r["code_files"],
              "code/native file(s),", r["binary_candidates"], "binary candidate(s)")
        print("RESULT:", r["status"])
        if r["scan_incomplete"]:
            print("Coverage incomplete or no suitable application files located.")
        if r["status"] == "PAYLOAD_DETECTED":
            print("Named payload candidate or known fingerprint found; not proof of activation.")
        elif r["status"] == "INDICATORS_DETECTED":
            print("References alone do not prove that the payload exists or is active.")
        elif r["status"] == "NO_KNOWN_INDICATORS":
            print("No known indicators in inspected files; not proof of absence system-wide.")
        if r["nix_paths"]:
            print("Nix store copies may be cached or inactive; detection does not identify a currently running application.")
        print(r["scope"])
    return r["exit_code"]

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("INCONCLUSIVE: scan interrupted", file=sys.stderr)
        sys.exit(3)
PYTHON
