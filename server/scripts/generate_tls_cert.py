"""
Pure-Python TLS 1.2+ Self-Signed Certificate & SHA-256 Pin Generator (F5).

No external OpenSSL binary required on Windows — uses `cryptography` directly!
Generates:
  - `server/cert.pem` (X.509 v3 RSA-2048 cert with SAN for localhost, 127.0.0.1, and LAN IPs)
  - `server/key.pem`  (PKCS#8 private key)
  - `server/cert_pin_sha256.txt` (SHA-256 DER fingerprint for Agent `--cert-pin`)

Usage:
    python server/scripts/generate_tls_cert.py
    python server/scripts/generate_tls_cert.py --ip 192.168.1.15 --days 365
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CERT_PATH = PROJECT_ROOT / "server" / "cert.pem"
DEFAULT_KEY_PATH = PROJECT_ROOT / "server" / "key.pem"
DEFAULT_PIN_PATH = PROJECT_ROOT / "server" / "cert_pin_sha256.txt"


def detect_local_lan_ips() -> List[str]:
    """Best-effort detection of the host's non-loopback IPv4 LAN addresses."""
    found: List[str] = []
    # Method 1: UDP connect probe (does not transmit packets)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                found.append(ip)
    except OSError:
        pass

    # Method 2: hostname resolution
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, family=socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in found:
                found.append(ip)
    except OSError:
        pass

    return found


def generate_self_signed_cert(
    cert_path: Path = DEFAULT_CERT_PATH,
    key_path: Path = DEFAULT_KEY_PATH,
    pin_path: Path = DEFAULT_PIN_PATH,
    extra_ips: Iterable[str] = (),
    extra_dns_names: Iterable[str] = (),
    days_valid: int = 365,
    common_name: str = "ogk-server.local",
) -> Tuple[Path, Path, str]:
    """Generate RSA-2048 X.509 v3 cert + key and return (cert_path, key_path, sha256_pin_hex)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Companion Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    dns_names = list(dict.fromkeys(["localhost", common_name, *extra_dns_names]))
    ip_strings = list(dict.fromkeys(["127.0.0.1", "::1", *detect_local_lan_ips(), *extra_ips]))

    san_entries: List[x509.GeneralName] = [x509.DNSName(name) for name in dns_names if name]
    for ip_str in ip_strings:
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str.strip())))
        except ValueError:
            continue

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    pin_sha256 = hashlib.sha256(cert_der).hexdigest().lower()

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    if pin_path is not None:
        pin_path.parent.mkdir(parents=True, exist_ok=True)
        pin_path.write_text(pin_sha256 + "\n", encoding="utf-8")

    return cert_path, key_path, pin_sha256


def compute_pem_cert_pin(cert_path: Path = DEFAULT_CERT_PATH) -> str:
    """Read an existing PEM cert and compute its SHA-256 DER fingerprint."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().lower()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate OGK TLS 1.2+ lab certificate & SHA-256 pin")
    parser.add_argument("--ip", action="append", default=[], help="Extra LAN/Tailscale IP to embed in SAN")
    parser.add_argument("--dns", action="append", default=[], help="Extra DNS hostname to embed in SAN")
    parser.add_argument("--days", type=int, default=365, help="Validity period in days (default: 365)")
    parser.add_argument("--cert", type=Path, default=DEFAULT_CERT_PATH, help="Output PEM cert path")
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH, help="Output PEM key path")
    parser.add_argument("--pin", type=Path, default=DEFAULT_PIN_PATH, help="Output SHA-256 pin path")
    args = parser.parse_args()

    cert_p, key_p, pin = generate_self_signed_cert(
        cert_path=args.cert,
        key_path=args.key,
        pin_path=args.pin,
        extra_ips=args.ip,
        extra_dns_names=args.dns,
        days_valid=args.days,
    )
    lan_ips = list(dict.fromkeys([*detect_local_lan_ips(), *args.ip]))
    print("=" * 72)
    print("OGK TLS 1.2+ Lab Certificate Generated!")
    print(f"  Certificate      : {cert_p}")
    print(f"  Private Key      : {key_p}")
    print(f"  SHA-256 Cert Pin : {pin}")
    print(f"  SAN IPs          : 127.0.0.1, {', '.join(lan_ips) if lan_ips else '(none detected)'}")
    print("  Next step (Agent): pass --cert-pin", pin)
    print("=" * 72)


if __name__ == "__main__":
    main()
