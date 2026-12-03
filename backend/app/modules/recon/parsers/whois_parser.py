"""WHOIS output parser for extracting registration, network, and nameserver assets."""
import re
from typing import List, Dict, Any

NO_DATA_MARKERS = (
    "no match for",
    "not found",
    "no whois server",
    "no entries found",
    "status: free",
)

KEY_VALUE_REGEX = re.compile(r"^\s*([A-Za-z0-9 _/\-]+?):\s*(.+?)\s*$")


class WhoisParser:
    """Parses raw WHOIS text output into structured host and nameserver assets."""

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        """
        Parse raw WHOIS text output into structured asset dicts.

        Returns:
            List of dictionaries with keys: 'type', 'value', 'details'.
        """
        if not raw_output or not raw_output.strip():
            return []

        lower_text = raw_output.lower()
        if any(marker in lower_text for marker in NO_DATA_MARKERS) and "domain name:" not in lower_text and "inetnum:" not in lower_text and "netrange:" not in lower_text:
            return []

        fields: Dict[str, str] = {}
        nameservers: List[str] = []

        for line in raw_output.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("%", "#", ">>>", "NOTICE:", "TERMS OF USE")):
                continue
            match = KEY_VALUE_REGEX.match(stripped)
            if not match:
                continue
            key = match.group(1).strip().lower()
            val = match.group(2).strip()
            if not val:
                continue

            if key in {"name server", "nserver", "nameserver"}:
                ns_clean = val.split()[0].rstrip(".").lower()
                if ns_clean and ns_clean not in nameservers:
                    nameservers.append(ns_clean)
            elif key in {"domain name", "domain"} and "domain" not in fields:
                fields["domain"] = val.lower()
            elif key in {"registrar"} and "registrar" not in fields:
                fields["registrar"] = val
            elif key in {"registrant organization", "orgname", "organization", "org"} and "organization" not in fields:
                fields["organization"] = val
            elif key in {"netname", "net name"} and "netname" not in fields:
                fields["netname"] = val
            elif key in {"cidr", "inetnum", "netrange"} and "cidr" not in fields:
                fields["cidr"] = val
            elif key in {"country", "registrant country"} and "country" not in fields:
                fields["country"] = val.upper()
            elif key in {"creation date", "created", "regdate"} and "created" not in fields:
                fields["created"] = val
            elif key in {"registry expiry date", "registrar registration expiration date", "expiry date", "expires"} and "expires" not in fields:
                fields["expires"] = val

        assets: List[Dict[str, Any]] = []
        primary_value = fields.get("domain") or fields.get("cidr") or fields.get("netname")
        if primary_value:
            assets.append({
                "type": "host",
                "value": primary_value,
                "details": {
                    "source": "whois",
                    **fields,
                },
            })

        for ns in nameservers:
            assets.append({
                "type": "service",
                "value": f"NS:{ns}",
                "details": {
                    "source": "whois",
                    "record_type": "NS",
                    "nameserver": ns,
                    "domain": fields.get("domain", ""),
                },
            })

        unique_assets: List[Dict[str, Any]] = []
        seen = set()
        for asset in assets:
            key = (asset["type"], asset["value"])
            if key not in seen:
                seen.add(key)
                unique_assets.append(asset)
        return unique_assets
