"""DefSIEM PKI: private CA, server certificate and agent certificate issuance.

Agents authenticate to the server with client certificates (mutual TLS).
The agent generates its own key pair; only a CSR crosses the network, so the
private key never leaves the endpoint.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import os
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORG = "DefSIEM"
AGENT_OU = "Agents"
SERVER_OU = "Server"


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _write_public(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o644)


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(path: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def load_key(path: str):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _san(names: Iterable[str]) -> x509.SubjectAlternativeName:
    entries: List[x509.GeneralName] = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return x509.SubjectAlternativeName(entries)


def create_ca(common_name: str = "DefSIEM Root CA", days: int = 3650):
    key = new_key()
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - _dt.timedelta(minutes=5))
        .not_valid_after(_now() + _dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA384())
    )
    return key, cert


def _leaf(ca_key, ca_cert: x509.Certificate, public_key, subject: x509.Name, days: int,
          eku: List, sans: Optional[Iterable[str]] = None) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - _dt.timedelta(minutes=5))
        .not_valid_after(_now() + _dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False,
                                     content_commitment=False, data_encipherment=False,
                                     key_agreement=True, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
    )
    if sans:
        builder = builder.add_extension(_san(sans), critical=False)
    return builder.sign(ca_key, hashes.SHA384())


def issue_server_cert(ca_key, ca_cert, sans: Iterable[str], days: int = 825):
    sans = list(sans)
    key = new_key()
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, SERVER_OU),
        x509.NameAttribute(NameOID.COMMON_NAME, sans[0] if sans else "defsiem-server"),
    ])
    cert = _leaf(ca_key, ca_cert, key.public_key(), subject, days,
                 [ExtendedKeyUsageOID.SERVER_AUTH], sans)
    return key, cert


def build_csr(key, agent_name: str) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent_name)]))
        .sign(key, hashes.SHA384())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def validate_agent_csr(csr_pem: bytes) -> x509.Certificate:
    """Parse and validate an agent CSR before consuming an enrollment token."""
    csr = x509.load_pem_x509_csr(csr_pem)
    if not csr.is_signature_valid:
        raise ValueError("CSR signature is invalid")
    if not isinstance(csr.public_key(), ec.EllipticCurvePublicKey):
        raise ValueError("agent keys must be ECDSA")
    return csr


def sign_agent_csr(ca_key, ca_cert, csr_pem: bytes, agent_id: str, days: int = 397) -> x509.Certificate:
    """Issue an agent certificate. The subject is set by the server, never by the CSR."""
    csr = validate_agent_csr(csr_pem)
    pub = csr.public_key()
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, AGENT_OU),
        x509.NameAttribute(NameOID.COMMON_NAME, agent_id),
    ])
    return _leaf(ca_key, ca_cert, pub, subject, days, [ExtendedKeyUsageOID.CLIENT_AUTH])


def agent_id_from_cert(cert: x509.Certificate) -> Optional[str]:
    ous = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if AGENT_OU not in ous or not cns:
        return None
    return str(cns[0])


def ensure_server_pki(ca_cert: str, ca_key: str, server_cert: str, server_key: str,
                      sans: Iterable[str]) -> Tuple[bool, bool]:
    """Create the CA and/or server certificate if missing. Returns (ca_created, server_created)."""
    ca_created = server_created = False
    if not (os.path.exists(ca_cert) and os.path.exists(ca_key)):
        key, cert = create_ca()
        _write_private(Path(ca_key), key_pem(key))
        _write_public(Path(ca_cert), cert_pem(cert))
        ca_created = True
    if ca_created or not (os.path.exists(server_cert) and os.path.exists(server_key)):
        ck, cc = load_key(ca_key), load_cert(ca_cert)
        key, cert = issue_server_cert(ck, cc, sans)
        _write_private(Path(server_key), key_pem(key))
        _write_public(Path(server_cert), cert_pem(cert))
        server_created = True
    return ca_created, server_created


def write_private(path: str, data: bytes) -> None:
    _write_private(Path(path), data)


def write_public(path: str, data: bytes) -> None:
    _write_public(Path(path), data)
