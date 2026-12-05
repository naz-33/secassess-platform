"""SSLScan tool adapter for safe TLS protocol, cipher, and certificate inspection."""
from typing import List, Dict, Any
from app.core.config import settings
from app.modules.scans.adapters.base import ToolAdapter
from app.modules.scans.validator import validate_scan_host_port
from app.modules.recon import SslscanParser


class SslscanAdapter(ToolAdapter):
    """Adapter executing sslscan with XML stdout and strict option allow-listing."""

    accepts_url = True

    def __init__(self, parser: SslscanParser | None = None):
        self._parser = parser or SslscanParser()

    @property
    def tool_name(self) -> str:
        return "sslscan"

    def build_command(self, target: str, options: Dict[str, Any] | None = None) -> List[str]:
        """
        Build argv list for sslscan ensuring XML output to stdout.

        Allowed options:
            - port (int, 1-65535, optional; defaults to URL port or 443)
            - show_sigs (bool, default False)
            - no_fallback (bool, default False)
        """
        opts = options or {}

        allowed_keys = {"port", "show_sigs", "no_fallback"}
        unknown_keys = set(opts.keys()) - allowed_keys
        if unknown_keys:
            raise ValueError(f"Disallowed sslscan options: {sorted(unknown_keys)}")

        explicit_port = opts.get("port")
        host, port = validate_scan_host_port(
            target,
            explicit_port=explicit_port,
            default_port=443,
        )

        show_sigs = opts.get("show_sigs", False)
        if not isinstance(show_sigs, bool):
            raise ValueError("sslscan 'show_sigs' option must be a boolean")

        no_fallback = opts.get("no_fallback", False)
        if not isinstance(no_fallback, bool):
            raise ValueError("sslscan 'no_fallback' option must be a boolean")

        argv = [settings.SSLSCAN_PATH, "--xml=-", "--no-colour"]
        if show_sigs:
            argv.append("--show-sigs")
        if no_fallback:
            argv.append("--no-fallback")

        host_fmt = f"[{host}]" if ":" in host else host
        argv.append(f"{host_fmt}:{port}")
        return argv

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        return self._parser.parse(raw_output)
