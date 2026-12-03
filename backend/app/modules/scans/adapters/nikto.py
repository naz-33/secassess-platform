"""Nikto tool adapter enforcing bounded, non-destructive web server scanning."""
import re
from typing import List, Dict, Any
from app.core.config import settings
from app.modules.scans.adapters.base import ToolAdapter
from app.modules.scans.validator import validate_scan_url
from app.modules.recon import NiktoParser

# Allow-list safe tuning flags: 1 (Interesting File), 2 (Misconfig), 3 (Info Disclosure), b (Software ID)
# Explicitly excludes DoS ('a'), remote file retrieval, command execution, etc.
SAFE_NIKTO_TUNING_REGEX = re.compile(r"^[123b]+$")


class NiktoAdapter(ToolAdapter):
    """Adapter executing Nikto web server assessment within strict safety bounds."""

    accepts_url = True

    def __init__(self, parser: NiktoParser | None = None):
        self._parser = parser or NiktoParser()

    @property
    def tool_name(self) -> str:
        return "nikto"

    def build_command(self, target: str, options: Dict[str, Any] | None = None) -> List[str]:
        """
        Build argv list for Nikto with strict tuning, pause, and maxtime bounds.

        Allowed options:
            - tuning (str, subset of '123b', default '123b')
            - max_time (int, 10-120 seconds, default 60)
            - pause (int, 0-5 seconds between requests, default 0)
            - no_ssl (bool, default False)
        """
        valid_url = validate_scan_url(target)
        opts = options or {}

        allowed_keys = {"tuning", "max_time", "pause", "no_ssl"}
        unknown_keys = set(opts.keys()) - allowed_keys
        if unknown_keys:
            raise ValueError(f"Disallowed Nikto scan options: {sorted(unknown_keys)}")

        tuning = str(opts.get("tuning", "123b")).strip()
        if not SAFE_NIKTO_TUNING_REGEX.match(tuning):
            raise ValueError(
                f"Invalid or disallowed Nikto tuning '{tuning}'. Only safe subset of '123b' is allowed."
            )

        max_time = opts.get("max_time", 60)
        try:
            max_time_int = int(max_time)
            if not (10 <= max_time_int <= 120):
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError(f"max_time must be an integer between 10 and 120 seconds, got: {max_time}")

        pause = opts.get("pause", 0)
        try:
            pause_int = int(pause)
            if not (0 <= pause_int <= 5):
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError(f"pause must be an integer between 0 and 5 seconds, got: {pause}")

        no_ssl = opts.get("no_ssl", False)
        if not isinstance(no_ssl, bool):
            raise ValueError("Nikto 'no_ssl' option must be a boolean")

        argv = [
            settings.NIKTO_PATH,
            "-h",
            valid_url,
            "-Format",
            "json",
            "-output",
            "-",
            "-nointeractive",
            "-Tuning",
            tuning,
            "-maxtime",
            f"{max_time_int}s",
        ]
        if pause_int > 0:
            argv.extend(["-Pause", str(pause_int)])
        if no_ssl:
            argv.append("-nossl")

        return argv

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        return self._parser.parse(raw_output)
