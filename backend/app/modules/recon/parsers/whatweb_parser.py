"""WhatWeb JSON output parser for extracting web endpoints and technology assets."""
import json
from typing import List, Dict, Any

METADATA_ONLY_PLUGINS = {
    "IP",
    "Country",
    "Title",
    "Cookies",
    "UncommonHeaders",
    "RedirectLocation",
    "HTML5",
    "Script",
    "MetaGenerator",
}


class WhatWebParser:
    """Parses WhatWeb '--log-json=-' output into structured asset dicts."""

    def _load_records(self, raw_output: str) -> List[Dict[str, Any]]:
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

        # Fallback: NDJSON lines
        records: List[Dict[str, Any]] = []
        for line in stripped.splitlines():
            line_s = line.strip().rstrip(",")
            if not line_s or line_s in {"[", "]"}:
                continue
            try:
                obj = json.loads(line_s)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Failed to parse WhatWeb JSON output: {exc}") from exc

        if not records:
            raise ValueError("Failed to parse WhatWeb JSON output: no valid JSON objects found")
        return records

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        """
        Parse raw WhatWeb JSON output into structured endpoint, host, and service assets.

        Raises:
            ValueError: If non-empty output is malformed JSON.
        """
        if not raw_output or not raw_output.strip():
            return []

        records = self._load_records(raw_output)
        assets: List[Dict[str, Any]] = []

        for rec in records:
            target_url = str(rec.get("target", "")).strip()
            http_status = rec.get("http_status")
            plugins = rec.get("plugins") or {}
            if not isinstance(plugins, dict):
                plugins = {}

            title_vals = (plugins.get("Title") or {}).get("string") or []
            title = str(title_vals[0]) if title_vals else ""

            server_vals = (plugins.get("HTTPServer") or {}).get("string") or []
            server = str(server_vals[0]) if server_vals else ""

            if target_url:
                assets.append({
                    "type": "endpoint",
                    "value": target_url,
                    "details": {
                        "source": "whatweb",
                        "http_status": http_status,
                        "title": title,
                        "server": server,
                        "technologies": sorted(plugins.keys()),
                    },
                })

            ip_vals = (plugins.get("IP") or {}).get("string") or []
            for ip in ip_vals:
                ip_str = str(ip).strip()
                if ip_str:
                    assets.append({
                        "type": "host",
                        "value": ip_str,
                        "details": {
                            "source": "whatweb",
                            "target": target_url,
                        },
                    })

            for plugin_name, plugin_data in plugins.items():
                if plugin_name in METADATA_ONLY_PLUGINS or not isinstance(plugin_data, dict):
                    continue
                versions = plugin_data.get("version") or []
                strings = plugin_data.get("string") or []
                version_str = str(versions[0]) if versions else (str(strings[0]) if strings else "")
                label = f"{plugin_name}:{version_str}" if version_str else plugin_name
                assets.append({
                    "type": "service",
                    "value": f"whatweb:{label}"[:1000],
                    "details": {
                        "source": "whatweb",
                        "name": plugin_name,
                        "version": version_str,
                        "target": target_url,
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
