"""SSLScan XML output parser for extracting TLS protocols, ciphers, and certificates."""
import xml.etree.ElementTree as ET
from typing import List, Dict, Any

DEPRECATED_SSL_VERSIONS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}


class SslscanParser:
    """Parses raw 'sslscan --xml=-' XML output into structured assets."""

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        """
        Parse raw sslscan XML string into host, port, and TLS service asset dicts.

        Raises:
            ValueError: If XML is malformed.
        """
        if not raw_output or not raw_output.strip():
            return []

        try:
            root = ET.fromstring(raw_output.strip())
        except ET.ParseError as exc:
            raise ValueError(f"Failed to parse sslscan XML output: {exc}") from exc

        assets: List[Dict[str, Any]] = []
        ssltests = root.findall("ssltest")
        if root.tag == "ssltest":
            ssltests = [root]

        for test_elem in ssltests:
            host = test_elem.get("host", "").strip()
            port_str = test_elem.get("port", "443").strip()
            try:
                port_num = int(port_str)
            except ValueError:
                port_num = 443

            if host:
                assets.append({
                    "type": "host",
                    "value": host,
                    "details": {
                        "source": "sslscan",
                        "host": host,
                    },
                })

            assets.append({
                "type": "port",
                "value": f"{port_num}/tcp",
                "details": {
                    "source": "sslscan",
                    "port": port_num,
                    "protocol": "tcp",
                    "state": "open",
                    "host": host,
                },
            })

            accepted_protocols: List[str] = []
            for proto in test_elem.findall("protocol"):
                if proto.get("enabled") == "1":
                    ptype = (proto.get("type") or "").upper()
                    pver = proto.get("version") or ""
                    label = f"{ptype}v{pver}" if ptype and pver else pver
                    if label and label not in accepted_protocols:
                        accepted_protocols.append(label)

            ciphers = test_elem.findall("cipher")
            weak_ciphers: List[str] = []
            for cipher in ciphers:
                status = (cipher.get("status") or "").lower()
                if status not in {"accepted", "preferred"}:
                    continue
                ssl_ver = cipher.get("sslversion") or ""
                if ssl_ver and ssl_ver not in accepted_protocols:
                    accepted_protocols.append(ssl_ver)
                try:
                    bits = int(cipher.get("bits") or "0")
                except ValueError:
                    bits = 0
                cname = cipher.get("cipher") or ""
                if bits < 128 or "RC4" in cname or "DES" in cname or "NULL" in cname or "EXPORT" in cname:
                    weak_ciphers.append(f"{ssl_ver}:{cname}")

            cert_elem = test_elem.find(".//certificate")
            cert_subject = ""
            cert_issuer = ""
            not_after = ""
            self_signed = False
            expired = False
            if cert_elem is not None:
                subj_el = cert_elem.find("subject")
                iss_el = cert_elem.find("issuer")
                na_el = cert_elem.find("not-valid-after")
                ss_el = cert_elem.find("self-signed")
                exp_el = cert_elem.find("expired")
                cert_subject = (subj_el.text or "").strip() if subj_el is not None else ""
                cert_issuer = (iss_el.text or "").strip() if iss_el is not None else ""
                not_after = (na_el.text or "").strip() if na_el is not None else ""
                self_signed = ((ss_el.text or "").strip().lower() == "true") if ss_el is not None else False
                expired = ((exp_el.text or "").strip().lower() == "true") if exp_el is not None else False

            deprecated = [p for p in accepted_protocols if p in DEPRECATED_SSL_VERSIONS]

            assets.append({
                "type": "service",
                "value": f"tls:{port_num}",
                "details": {
                    "source": "sslscan",
                    "name": "tls",
                    "port": port_num,
                    "host": host,
                    "accepted_protocols": accepted_protocols,
                    "deprecated_protocols": deprecated,
                    "ciphers_count": len(ciphers),
                    "weak_ciphers": weak_ciphers[:25],
                    "certificate_subject": cert_subject,
                    "certificate_issuer": cert_issuer,
                    "not_after": not_after,
                    "self_signed": self_signed,
                    "expired": expired,
                },
            })

        return assets
