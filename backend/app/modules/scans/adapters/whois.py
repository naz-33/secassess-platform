"""WHOIS tool adapter enforcing strict target validation and option allow-listing."""
from typing import List, Dict, Any
from app.core.config import settings
from app.modules.scans.adapters.base import ToolAdapter
from app.modules.scans.validator import validate_scan_target
from app.modules.recon import WhoisParser


class WhoisAdapter(ToolAdapter):
    """Adapter executing passive WHOIS lookups within strict safe limits."""

    def __init__(self, parser: WhoisParser | None = None):
        self._parser = parser or WhoisParser()

    @property
    def tool_name(self) -> str:
        return "whois"

    def build_command(self, target: str, options: Dict[str, Any] | None = None) -> List[str]:
        """
        Build argv list for whois lookup.

        Allowed options:
            - verbose (bool, optional, default False)
        """
        valid_host = validate_scan_target(target)
        opts = options or {}

        allowed_keys = {"verbose"}
        unknown_keys = set(opts.keys()) - allowed_keys
        if unknown_keys:
            raise ValueError(f"Disallowed WHOIS scan options: {sorted(unknown_keys)}")

        if "verbose" in opts and not isinstance(opts["verbose"], bool):
            raise ValueError("WHOIS 'verbose' option must be a boolean")

        return [settings.WHOIS_PATH, valid_host]

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        return self._parser.parse(raw_output)
