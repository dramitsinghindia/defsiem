import os

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from defsiem import pki


def test_agent_csr_signing_ignores_requested_subject():
    ca_key, ca = pki.create_ca()
    key = pki.new_key()
    csr = pki.build_csr(key, "CN-the-agent-wants")
    cert = pki.sign_agent_csr(ca_key, ca, csr, "agt-123")
    assert pki.agent_id_from_cert(cert) == "agt-123"
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                           __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["ECDSA"]).ECDSA(
                               cert.signature_hash_algorithm))


def test_server_cert_is_not_an_agent_identity(tmp_path):
    paths = [str(tmp_path / n) for n in ("ca.pem", "ca-key.pem", "s.pem", "s-key.pem")]
    assert pki.ensure_server_pki(*paths, ["defsiem-server", "127.0.0.1"]) == (True, True)
    assert pki.ensure_server_pki(*paths, ["defsiem-server"]) == (False, False)
    cert = pki.load_cert(paths[2])
    assert pki.agent_id_from_cert(cert) is None
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "defsiem-server" in sans.get_values_for_type(x509.DNSName)
    if os.name != "nt":  # POSIX permission bits; Windows relies on the ProgramData ACL set by install.ps1
        assert (tmp_path / "ca-key.pem").stat().st_mode & 0o777 == 0o600


def test_secure_dir_tolerates_foreign_mount_points(tmp_path, monkeypatch):
    from defsiem import schema
    own = tmp_path / "own"
    schema.secure_dir(own)
    if os.name != "nt":
        assert own.stat().st_mode & 0o777 == 0o700
    # Simulate a Kubernetes volume owned by another uid: chmod must not be attempted / must not raise.
    def deny(*_a, **_k):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(os, "chmod", deny)
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 4242)
    schema.secure_dir(tmp_path / "mounted")
    schema.secure_dir(own)
