"""Static, read-only audit of Magisk / KernelSU / APatch module ZIPs.

Nothing in the archive is ever executed or extracted to disk.  The auditor
only reads entries through :mod:`zipfile` and pattern-matches text, so it is
safe to run on a module you do not trust yet -- which is the whole point:
check *before* flashing, not after the bootloop.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")
_DEDUCT = {"info": 0, "low": 2, "medium": 6, "high": 15, "critical": 35}

ID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]+$")
SCRIPT_NAMES = {
    "customize.sh", "post-fs-data.sh", "service.sh", "action.sh",
    "uninstall.sh", "boot-completed.sh", "post-mount.sh",
}
# (rule id, severity, regex, message)
SCRIPT_RULES = [
    ("raw-block-write", "critical",
     r"\bdd\b[^\n]*\bof=/dev/block",
     "writes raw bytes to a block device (dd of=/dev/block/...)"),
    ("format-partition", "critical",
     r"\b(mkfs|mke2fs|make_ext4fs|wipefs)\b",
     "formats a partition"),
    ("recursive-delete-root", "critical",
     r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(/|/system|/data|/vendor|/product)(\s|/\*|$)",
     "recursively deletes a top-level system path"),
    ("remote-code-exec", "critical",
     r"\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|ash)\b",
     "downloads and immediately executes remote code (curl|sh)"),
    ("encoded-exec", "high",
     r"base64\s+(-d|--decode)[^\n|]*\|\s*(sh|bash|ash)\b",
     "decodes base64 straight into a shell"),
    ("eval-download", "high",
     r"\beval\b[^\n]*\$\(\s*(curl|wget)\b",
     "evals downloaded content"),
    ("selinux-permissive", "high",
     r"\bsetenforce\s+0\b",
     "switches SELinux to permissive (setenforce 0)"),
    ("system-remount-rw", "high",
     r"mount[^\n]*remount[^\n]*\brw\b[^\n]*/(system|vendor|product)\b",
     "remounts a system partition read-write"),
    ("setuid-binary", "high",
     r"chmod\s+(\+s|[0-7]*[4567][0-7]{3})\b",
     "sets the setuid/setgid bit"),
    ("world-writable", "medium",
     r"chmod\s+(-R\s+)?0?777\b",
     "makes files world-writable (chmod 777)"),
    ("kernel-module-load", "high",
     r"\binsmod\b",
     "loads a kernel module"),
    ("flash-image", "high",
     r"\b(flash_image|fastboot\s+flash)\b",
     "flashes a partition image"),
    ("reboot-bootloader", "medium",
     r"\breboot\s+(bootloader|recovery|fastboot)\b",
     "reboots into bootloader/recovery"),
    ("persist-prop", "medium",
     r"\b(setprop|resetprop)\s+persist\.",
     "writes a persistent property (survives uninstall)"),
    ("readonly-prop", "medium",
     r"\bresetprop\s+ro\.",
     "rewrites a read-only ro.* property"),
    ("disable-package", "medium",
     r"\bpm\s+(disable|uninstall)\b",
     "disables/uninstalls packages via pm"),
    ("global-setting", "low",
     r"\bsettings\s+put\s+(global|secure)\b",
     "writes a global/secure Android setting"),
    ("iptables", "medium",
     r"\biptables\b",
     "modifies firewall rules"),
    ("network-fetch", "low",
     r"\b(curl|wget)\s+https?://",
     "fetches from the network at install/boot time"),
    ("hardcoded-module-path", "low",
     r"/data/adb/modules/[a-zA-Z]",
     "hardcodes a module path instead of ${0%/*} / $MODPATH"),
    ("busy-loop", "medium",
     r"while\s+(true|:)\s*;?\s*do(?![\s\S]{0,200}?\bsleep\b)",
     "busy loop with no sleep nearby (CPU / boot delay risk)"),
]
SENSITIVE_PROPS = {
    "ro.debuggable": ("1", "high", "enables debuggable mode"),
    "ro.secure": ("0", "high", "disables ro.secure"),
    "ro.adb.secure": ("0", "high", "disables ADB authentication"),
    "persist.sys.usb.config": (None, "medium", "changes USB configuration"),
    "ro.build.type": ("eng", "medium", "spoofs an eng build"),
    "ro.build.tags": ("test-keys", "medium", "spoofs test-keys"),
}
ELF_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "arm64", 243: "riscv"}
ABI_MACHINE = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm",
               "x86_64": "x86_64", "x86": "x86"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    path: str = ""
    line: int = 0
    excerpt: str = ""


@dataclass
class Report:
    archive: str
    sha256: str = ""
    module: dict = field(default_factory=dict)
    files: int = 0
    total_bytes: int = 0
    overlay_paths: list = field(default_factory=list)
    binaries: list = field(default_factory=list)
    props: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(_DEDUCT[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 55 \
            else "D" if s >= 35 else "F"

    @property
    def worst(self) -> str:
        if not self.findings:
            return "info"
        return max((f.severity for f in self.findings),
                   key=SEVERITIES.index)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(score=self.score, grade=self.grade, worst=self.worst)
        return d


def _elf_machine(data: bytes):
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    endian = "<" if data[5] == 1 else ">"
    (machine,) = struct.unpack(endian + "H", data[18:20])
    return ELF_MACHINES.get(machine, f"machine-{machine}")


def parse_prop(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def audit(path) -> Report:
    p = Path(path)
    rep = Report(archive=str(p))
    raw = p.read_bytes()
    rep.sha256 = hashlib.sha256(raw).hexdigest()
    if not zipfile.is_zipfile(p):
        rep.findings.append(Finding("not-a-zip", "critical",
                                    "not a ZIP archive"))
        return rep
    with zipfile.ZipFile(p) as zf:
        infos = zf.infolist()
        rep.files = len(infos)
        names = [i.filename for i in infos]
        _check_structure(rep, infos, names)
        for info in infos:
            name = info.filename
            if name.endswith("/"):
                continue
            rep.total_bytes += info.file_size
            if info.compress_size and info.file_size / max(info.compress_size, 1) > 200 \
                    and info.file_size > 10 * 1024 * 1024:
                rep.findings.append(Finding(
                    "zip-bomb-ratio", "high",
                    f"extreme compression ratio ({info.file_size // max(info.compress_size,1)}:1)",
                    name))
            if name.startswith("system/") or name.startswith("vendor/") \
                    or name.startswith("product/"):
                rep.overlay_paths.append(name)
            data = None
            base = name.rsplit("/", 1)[-1]
            need = (base in SCRIPT_NAMES or name.endswith(".sh")
                    or base in ("module.prop", "system.prop", "sepolicy.rule")
                    or name.startswith("zygisk/") or base.endswith((".so", ".apk"))
                    or "/bin/" in name)
            if need and info.file_size <= 8 * 1024 * 1024:
                try:
                    data = zf.read(info)
                except Exception as exc:  # encrypted / corrupt entry
                    rep.findings.append(Finding("unreadable-entry", "medium",
                                                f"cannot read entry: {exc}", name))
                    continue
            if base == "module.prop" and "/" not in name and data is not None:
                _check_module_prop(rep, data)
            elif base == "system.prop" and data is not None:
                rep.props = parse_prop(data.decode("utf-8", "replace"))
                _check_props(rep, name)
            elif base == "sepolicy.rule" and data is not None:
                _check_sepolicy(rep, name, data.decode("utf-8", "replace"))
            elif name.endswith(".sh") and data is not None:
                _check_script(rep, name, data.decode("utf-8", "replace"))
            if data is not None:
                _check_binary(rep, name, data)
            if base == ".replace":
                rep.findings.append(Finding(
                    "replace-dir", "medium",
                    ".replace marker: whole directory replaces the stock one",
                    name))
            if "/priv-app/" in name and base.endswith(".apk"):
                rep.findings.append(Finding(
                    "priv-app", "medium",
                    "installs a privileged system app", name))
            if name.startswith("system/framework/") and base.endswith(".jar"):
                rep.findings.append(Finding(
                    "framework-jar", "high",
                    "overlays a framework JAR (bootloop-prone)", name))
    if not rep.module:
        rep.findings.append(Finding("no-module-prop", "critical",
                                    "no module.prop at ZIP root: not an "
                                    "installable module (or wrapped in a folder)"))
    rep.findings.sort(key=lambda f: -SEVERITIES.index(f.severity))
    return rep


def _check_structure(rep, infos, names):
    seen = set()
    for info in infos:
        name = info.filename
        if name in seen:
            rep.findings.append(Finding("duplicate-entry", "medium",
                                        "duplicate ZIP entry", name))
        seen.add(name)
        if name.startswith("/") or ".." in Path(name).parts:
            rep.findings.append(Finding("zip-slip", "critical",
                                        "entry escapes the install directory",
                                        name))
        mode = info.external_attr >> 16
        if mode and (mode & 0o170000) == 0o120000:
            rep.findings.append(Finding("symlink-entry", "high",
                                        "symlink entry in archive", name))
        if info.flag_bits & 0x1:
            rep.findings.append(Finding("encrypted-entry", "medium",
                                        "password-encrypted entry", name))
    if "module.prop" not in names:
        nested = [n for n in names if n.endswith("/module.prop")]
        if nested:
            rep.findings.append(Finding(
                "wrapped-module", "high",
                f"module.prop is nested at {nested[0]}; managers expect it "
                "at the ZIP root", nested[0]))


def _check_module_prop(rep, data: bytes):
    if b"\r\n" in data:
        rep.findings.append(Finding("crlf-module-prop", "medium",
                                    "module.prop uses CRLF line endings "
                                    "(spec requires LF)", "module.prop"))
    rep.module = parse_prop(data.decode("utf-8", "replace"))
    for key in ("id", "name", "version", "versionCode", "author", "description"):
        if not rep.module.get(key):
            rep.findings.append(Finding("missing-field", "medium",
                                        f"module.prop missing '{key}'",
                                        "module.prop"))
    mid = rep.module.get("id", "")
    if mid and not ID_RE.match(mid):
        rep.findings.append(Finding("bad-module-id", "high",
                                    f"module id '{mid}' violates "
                                    "^[a-zA-Z][a-zA-Z0-9._-]+$", "module.prop"))
    vc = rep.module.get("versionCode", "")
    if vc and not vc.isdigit():
        rep.findings.append(Finding("bad-version-code", "medium",
                                    "versionCode is not an integer",
                                    "module.prop"))
    upd = rep.module.get("updateJson", "")
    if upd.startswith("http://"):
        rep.findings.append(Finding("http-update-json", "high",
                                    "updateJson over plain HTTP (MITM can "
                                    "push a malicious update)", "module.prop"))


def _check_props(rep, name):
    for key, value in rep.props.items():
        if key in SENSITIVE_PROPS:
            bad, sev, msg = SENSITIVE_PROPS[key]
            if bad is None or value == bad:
                rep.findings.append(Finding("sensitive-prop", sev,
                                            f"{key}={value}: {msg}", name))


def _check_sepolicy(rep, name, text):
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("permissive"):
            rep.findings.append(Finding("sepolicy-permissive", "high",
                                        "sepolicy makes a domain permissive",
                                        name, i, s[:120]))
        elif re.match(r"allow\s+\S+\s+\S+\s+\*\s+\*", s) or \
                re.match(r"allow\s+\*\s", s):
            rep.findings.append(Finding("sepolicy-wildcard", "high",
                                        "wildcard SELinux allow rule",
                                        name, i, s[:120]))


def _check_script(rep, name, text):
    base = name.rsplit("/", 1)[-1]
    if base == "post-fs-data.sh" and re.search(r"\bsleep\s+([5-9]|\d{2,})\b", text):
        rep.findings.append(Finding(
            "early-boot-sleep", "medium",
            "long sleep in post-fs-data.sh blocks early boot", name))
    for rule, sev, pattern, msg in SCRIPT_RULES:
        for m in re.finditer(pattern, text, re.M):
            line = text.count("\n", 0, m.start()) + 1
            excerpt = text.splitlines()[line - 1].strip()[:120] \
                if line <= len(text.splitlines()) else ""
            if excerpt.startswith("#"):
                continue
            rep.findings.append(Finding(rule, sev, msg, name, line, excerpt))


def _check_binary(rep, name, data):
    machine = _elf_machine(data)
    if machine:
        rep.binaries.append({"path": name, "arch": machine,
                             "bytes": len(data)})
        parts = name.split("/")
        if parts[0] == "zygisk" and len(parts) > 1:
            abi = parts[1].rsplit(".", 1)[0]
            want = ABI_MACHINE.get(abi)
            if want and want != machine:
                rep.findings.append(Finding(
                    "zygisk-abi-mismatch", "high",
                    f"zygisk/{abi} library is actually {machine} ELF; "
                    "will fail to load / crash zygote", name))
    elif name.endswith(".so"):
        rep.findings.append(Finding("fake-so", "medium",
                                    ".so file is not an ELF binary", name))


def conflicts(reports) -> list:
    """Cross-module conflicts: same overlay path, id, or prop value clash."""
    out = []
    by_path, by_id, by_prop = {}, {}, {}
    for rep in reports:
        label = (f"{rep.module['id']} ({Path(rep.archive).name})"
                 if rep.module.get("id") else Path(rep.archive).name)
        if rep.module.get("id"):
            by_id.setdefault(rep.module["id"], []).append(label)
        for path in rep.overlay_paths:
            by_path.setdefault(path, []).append(label)
        for k, v in rep.props.items():
            by_prop.setdefault(k, {})[label] = v
    for mid, owners in by_id.items():
        if len(owners) > 1:
            out.append(Finding("duplicate-module-id", "high",
                               f"module id '{mid}' claimed by {len(owners)} "
                               "archives; installing one replaces the other"))
    for path, owners in sorted(by_path.items()):
        if len(set(owners)) > 1:
            out.append(Finding("overlay-conflict", "medium",
                               f"{path} overlaid by {', '.join(sorted(set(owners)))}"
                               " (last mounted wins)", path))
    for key, vals in sorted(by_prop.items()):
        if len(set(vals.values())) > 1:
            out.append(Finding("prop-conflict", "medium",
                               f"{key} set differently: " +
                               ", ".join(f"{k}={v}" for k, v in vals.items())))
    return out
