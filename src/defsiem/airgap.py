"""Signed offline update bundles for air-gapped deployments.

A bundle is a deterministic ``.tar.gz`` that is carried across the air gap
(USB, data diode, one-way transfer). Its layout:

    manifest.json   {"format": "defsiem-bundle/1", "sequence": N, "files": {path: sha256}, ...}
    manifest.sig    Ed25519 signature over the exact bytes of manifest.json
    rules/...       detection rules (*.yml)
    intel/...       threat-intel indicator lists (*.csv)
    packages/...    DefSIEM software (wheels / installers) for agents and servers

Verification is fail-closed: unknown signer, bad signature, hash mismatch,
unlisted or unsafe member, or a ``sequence`` not greater than the last
applied bundle (replay / rollback) rejects the bundle.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

FORMAT = "defsiem-bundle/1"
SECTIONS = ("rules", "intel", "packages")
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 20000


class BundleError(ValueError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def keygen(private_path: str, public_path: str) -> str:
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    for path in (private_path, public_path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv)
    Path(public_path).write_bytes(pub)
    return key_id(key.public_key())


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _sha256(raw)[:16]


def load_private(path: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise BundleError(f"{path} is not an Ed25519 private key")
    return key


def load_public_keys(paths: Iterable[str]) -> Dict[str, Ed25519PublicKey]:
    keys: Dict[str, Ed25519PublicKey] = {}
    for path in paths:
        pub = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            raise BundleError(f"{path} is not an Ed25519 public key")
        keys[key_id(pub)] = pub
    return keys


def _collect(section: str, src: Optional[str]) -> Dict[str, bytes]:
    files: Dict[str, bytes] = {}
    if not src:
        return files
    base = Path(src)
    if not base.is_dir():
        raise BundleError(f"{section} source {src} is not a directory")
    for path in sorted(base.rglob("*")):
        if path.is_file() and not path.name.startswith("."):
            files[f"{section}/{path.relative_to(base).as_posix()}"] = path.read_bytes()
    return files


def create_bundle(output: str, private_key: str, sequence: int, rules_dir: Optional[str] = None,
                  intel_dir: Optional[str] = None, packages_dir: Optional[str] = None,
                  description: str = "") -> Dict:
    key = load_private(private_key)
    files: Dict[str, bytes] = {}
    for section, src in (("rules", rules_dir), ("intel", intel_dir), ("packages", packages_dir)):
        files.update(_collect(section, src))
    if not files:
        raise BundleError("bundle would be empty: give --rules, --intel and/or --packages")
    manifest = {
        "format": FORMAT,
        "sequence": int(sequence),
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "description": description,
        "signer": key_id(key.public_key()),
        "sections": sorted({p.split("/", 1)[0] for p in files}),
        "files": {p: _sha256(b) for p, b in sorted(files.items())},
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    members = {"manifest.json": manifest_bytes, "manifest.sig": key.sign(manifest_bytes)}
    members.update(files)
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        for name in ["manifest.json", "manifest.sig"] + sorted(files):
            info = tarfile.TarInfo(name)
            info.size = len(members[name])
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(members[name]))
    manifest["bundle_sha256"] = _sha256(Path(output).read_bytes())
    return manifest


def _safe_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name:
        return False
    parts = name.split("/")
    return ".." not in parts and "" not in parts and (name in ("manifest.json", "manifest.sig")
                                                       or parts[0] in SECTIONS)


def read_bundle(path: str, trusted: Dict[str, Ed25519PublicKey]) -> tuple:
    """Verify a bundle and return (manifest, {member: bytes}). Raises BundleError."""
    if not trusted:
        raise BundleError("no trusted bundle signing keys are configured")
    contents: Dict[str, bytes] = {}
    try:
        with tarfile.open(path, "r:gz") as tar:
            members = tar.getmembers()
            if len(members) > MAX_MEMBERS:
                raise BundleError("too many members")
            for m in members:
                if not m.isfile() or not _safe_name(m.name):
                    raise BundleError(f"unsafe bundle member {m.name!r}")
                if m.size > MAX_MEMBER_BYTES:
                    raise BundleError(f"member {m.name} exceeds size limit")
                if m.name in contents:
                    raise BundleError(f"duplicate member {m.name}")
                fh = tar.extractfile(m)
                contents[m.name] = fh.read() if fh else b""
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BundleError(f"not a readable bundle: {exc}") from exc
    try:
        manifest_bytes, sig = contents.pop("manifest.json"), contents.pop("manifest.sig")
    except KeyError as exc:
        raise BundleError("bundle is missing manifest.json or manifest.sig") from exc
    manifest = json.loads(manifest_bytes)
    if manifest.get("format") != FORMAT:
        raise BundleError(f"unsupported bundle format {manifest.get('format')!r}")
    pub = trusted.get(str(manifest.get("signer")))
    if pub is None:
        raise BundleError(f"bundle signer {manifest.get('signer')} is not trusted")
    try:
        pub.verify(sig, manifest_bytes)
    except InvalidSignature as exc:
        raise BundleError("bundle signature is INVALID") from exc
    listed = manifest.get("files", {})
    if set(listed) != set(contents):
        raise BundleError(f"bundle contents differ from manifest: "
                          f"extra={sorted(set(contents) - set(listed))} missing={sorted(set(listed) - set(contents))}")
    for name, digest in listed.items():
        if _sha256(contents[name]) != digest:
            raise BundleError(f"hash mismatch for {name}")
    return manifest, contents


def _replace_dir(target: Path, files: Dict[str, bytes]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".bundle-", dir=str(target.parent)))
    try:
        for rel, data in files.items():
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        old = target.with_name(target.name + ".old")
        if old.exists():
            shutil.rmtree(old)
        if target.exists():
            os.replace(target, old)
        os.replace(staging, target)
        if old.exists():
            shutil.rmtree(old)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def apply_bundle(path: str, trusted: Dict[str, Ed25519PublicKey], last_sequence: int, rules_dir: str,
                 intel_dir: str, packages_dir: str, validate_rules=None) -> Dict:
    """Verify then atomically install each section into ``<dir>/bundle``."""
    manifest, contents = read_bundle(path, trusted)
    if int(manifest.get("sequence", 0)) <= last_sequence:
        raise BundleError(f"bundle sequence {manifest.get('sequence')} is not newer than applied "
                          f"sequence {last_sequence} (replay/rollback refused)")
    sections: Dict[str, Dict[str, bytes]] = {s: {} for s in SECTIONS}
    for name, data in contents.items():
        section, rel = name.split("/", 1)
        sections[section][rel] = data
    if validate_rules and sections["rules"]:
        validate_rules(sections["rules"])
    targets = {"rules": rules_dir, "intel": intel_dir, "packages": packages_dir}
    installed: List[str] = []
    for section, files in sections.items():
        if files:
            _replace_dir(Path(targets[section]) / "bundle", files)
            installed.append(section)
    manifest["installed"] = installed
    return manifest
