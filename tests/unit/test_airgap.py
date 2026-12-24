import io
import json
import tarfile

import pytest

from defsiem.airgap import BundleError, apply_bundle, create_bundle, keygen, load_public_keys, read_bundle


@pytest.fixture
def keys(tmp_path):
    keygen(str(tmp_path / "k.pem"), str(tmp_path / "k.pub"))
    keygen(str(tmp_path / "evil.pem"), str(tmp_path / "evil.pub"))
    return tmp_path


@pytest.fixture
def content(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "r.yml").write_text("id: B-0001\nname: b\nlevel: 3\nmatch: {field: a, equals: 1}\n")
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "ips.csv").write_text("type,value,source\nip,203.0.113.9,feed\n")
    return tmp_path


def test_roundtrip_and_apply(keys, content, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    m = create_bundle(out, str(keys / "k.pem"), 5, str(content / "rules"), str(content / "intel"))
    assert m["sections"] == ["intel", "rules"]
    trusted = load_public_keys([str(keys / "k.pub")])
    manifest, files = read_bundle(out, trusted)
    assert set(files) == {"rules/r.yml", "intel/ips.csv"}
    res = apply_bundle(out, trusted, 4, str(tmp_path / "rules_dst"), str(tmp_path / "intel_dst"), str(tmp_path / "pkg"))
    assert (tmp_path / "rules_dst" / "bundle" / "r.yml").exists()
    assert (tmp_path / "intel_dst" / "bundle" / "ips.csv").exists()
    assert res["installed"] == ["rules", "intel"] or set(res["installed"]) == {"rules", "intel"}


def test_bundles_are_deterministic(keys, content, tmp_path):
    a, b = str(tmp_path / "a.tgz"), str(tmp_path / "b.tgz")
    create_bundle(a, str(keys / "k.pem"), 1, str(content / "rules"))
    create_bundle(b, str(keys / "k.pem"), 1, str(content / "rules"))
    ma, _ = read_bundle(a, load_public_keys([str(keys / "k.pub")]))
    mb, _ = read_bundle(b, load_public_keys([str(keys / "k.pub")]))
    assert ma["files"] == mb["files"]


def test_untrusted_signer_rejected(keys, content, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    create_bundle(out, str(keys / "evil.pem"), 1, str(content / "rules"))
    with pytest.raises(BundleError, match="not trusted"):
        read_bundle(out, load_public_keys([str(keys / "k.pub")]))


def test_replay_rejected(keys, content, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    create_bundle(out, str(keys / "k.pem"), 3, str(content / "rules"))
    with pytest.raises(BundleError, match="replay"):
        apply_bundle(out, load_public_keys([str(keys / "k.pub")]), 3, str(tmp_path / "r"), str(tmp_path / "i"),
                     str(tmp_path / "p"))


def _rewrite(src, dst, mutate):
    with tarfile.open(src, "r:gz") as tin:
        members = {m.name: tin.extractfile(m).read() for m in tin.getmembers()}
    mutate(members)
    with tarfile.open(dst, "w:gz") as tout:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tout.addfile(info, io.BytesIO(data))


def test_tampered_file_rejected(keys, content, tmp_path):
    out, bad = str(tmp_path / "b.tar.gz"), str(tmp_path / "bad.tar.gz")
    create_bundle(out, str(keys / "k.pem"), 1, str(content / "rules"))
    _rewrite(out, bad, lambda m: m.__setitem__("rules/r.yml", b"id: EVIL-01\nmatch: {field: a, equals: 1}\n"))
    with pytest.raises(BundleError, match="hash mismatch"):
        read_bundle(bad, load_public_keys([str(keys / "k.pub")]))


def test_tampered_manifest_rejected(keys, content, tmp_path):
    out, bad = str(tmp_path / "b.tar.gz"), str(tmp_path / "bad.tar.gz")
    create_bundle(out, str(keys / "k.pem"), 1, str(content / "rules"))

    def bump(m):
        doc = json.loads(m["manifest.json"])
        doc["sequence"] = 999
        m["manifest.json"] = json.dumps(doc).encode()
    _rewrite(out, bad, bump)
    with pytest.raises(BundleError, match="INVALID"):
        read_bundle(bad, load_public_keys([str(keys / "k.pub")]))


def test_extra_and_traversal_members_rejected(keys, content, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    create_bundle(out, str(keys / "k.pem"), 1, str(content / "rules"))
    for name in ("rules/extra.yml", "../etc/passwd", "rules/../../x"):
        bad = str(tmp_path / "bad.tar.gz")
        _rewrite(out, bad, lambda m: m.__setitem__(name, b"x"))
        with pytest.raises(BundleError):
            read_bundle(bad, load_public_keys([str(keys / "k.pub")]))


def test_no_trusted_keys_fails_closed(keys, content, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    create_bundle(out, str(keys / "k.pem"), 1, str(content / "rules"))
    with pytest.raises(BundleError, match="no trusted"):
        read_bundle(out, {})
