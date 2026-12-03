"""Nikto JSON output parser for extracting web server banners and discovered paths."""
import json
from typing import List, Dict, Any


class NiktoParser:
    """Parses raw 'nikto -Format json -output -' output into structured assets."""

    def _load_reports(self, raw_output: str) -> List[Dict[str, Any]]:
        stripped = raw_output.strip()
        if not stripped:
            return []

        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                return [item for item in loaded if isinstance(item, dict)]
            if isinstance(loaded, dict):
                return [loaded]
        except json.JSONDecodeError:
            pass

        reports: List[Dict[str, Any]] = []
        for line in stripped.splitlines():
            line_s = line.strip()
            if not line_s or not line_s.startswith("{"):
                continue
            try:
                obj = json.loads(line_s)
                if isinstance(obj, dict):
                    reports.append(obj)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Failed to parse Nikto JSON output: {exc}") from exc

        if not reports:
            raise ValueError("Failed to parse Nikto JSON output: no valid JSON objects found")
        return reports

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        """
        Parse Nikto JSON output into host, service, and endpoint asset dicts.

        Raises:
            ValueError: If non-empty output is unparseable JSON.
        """
        if not raw_output or not raw_output.strip():
            return []

        reports = self._load_reports(raw_output)
        assets: List[Dict[str, Any]] = []

        for rep in reports:
            host = str(rep.get("host") or "").strip()
            ip = str(rep.get("ip") or "").strip()
            port_raw = rep.get("port") or 80
            try:
                port_num = int(port_raw)
            except (TypeError, ValueError):
                port_num = 80
            banner = str(rep.get("banner") or "").strip()

            host_val = ip or host
            if host_val:
                assets.append({
                    "type": "host",
                    "value": host_val,
                    "details": {
                        "source": "nikto",
                        "hostname": host,
                        "ip": ip,
                    },
                })

            service_name = "https" if port_num == 443 else "http"
            assets.append({
                "type": "service",
                "value": f"{service_name}:{port_num}",
                "details": {
                    "source": "nikto",
                    "name": service_name,
                    "port": port_num,
                    "banner": banner,
                    "host": host_val,
                },
            })

            vulns = rep.get("vulnerabilities") or []
            if isinstance(vulns, list):
                for item in vulns:
                    if not isinstance(item, dict):
                        continue
                    url_path = str(item.get("url") or "/").strip()
                    method = str(item.get("method") or "GET").strip().upper()
                    msg = str(item.get("msg") or "").strip()
                    finding_id = str(item.get("id") or "").strip()
                    osvdb = str(item.get("OSVDB") or item.get("osvdb") or "").strip()

                    endpoint_val = url_path if url_path.startswith(("http://", "https://")) else f"{service_name}://{host or host_val}:{port_num}{url_path if url_path.startswith('/') else '/' + url_path}"
                    assets.append({
                        "type": "endpoint",
                        "value": endpoint_val[:1000],
                        "details": {
                            "source": "nikto",
                            "method": method,
                            "nikto_id": finding_id,
                            "osvdb": osvdb,
                            "msg": msg[:500],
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
