"""WhatWeb tool adapter enforcing strict non-destructive fingerprinting options."""
from typing import List, Dict, Any
from app.core.config import settings
from app.modules.scans.adapters.base import ToolAdapter
from app.modules.scans.validator import validate_scan_url
from app.modules.recon import WhatWebParser

ALLOWED_AGGRESSION_LEVELS = {1, 3}
ALLOWED_REDIRECT_MODES = {"never", "http-only", "same-site"}


class WhatWebAdapter(ToolAdapter):
    """Adapter executing WhatWeb web technology fingerprinting safely."""

    accepts_url = True

    def __init__(self, parser: WhatWebParser | None = None):
        self._parser = parser or WhatWebParser()

    @property
    def tool_name(self) -> str:
        return "whatweb"

    def build_command(self, target: str, options: Dict[str, Any] | None = None) -> List[str]:
        """
        Build argv list for WhatWeb ensuring non-destructive flags and JSON stdout.

        Allowed options:
            - aggression (int, 1 or 3, default 1)
            - follow_redirect (str, 'never' | 'http-only' | 'same-site', default 'same-site')
            - max_threads (int, 1-5, default 1)
        """
        valid_url = validate_scan_url(target)
        opts = options or {}

        allowed_keys = {"aggression", "follow_redirect", "max_threads"}
        unknown_keys = set(opts.keys()) - allowed_keys
        if unknown_keys:
            raise ValueError(f"Disallowed WhatWeb scan options: {sorted(unknown_keys)}")

        aggression = opts.get("aggression", 1)
        try:
            aggression_int = int(aggression)
        except (TypeError, ValueError):
            raise ValueError(f"aggression must be 1 or 3, got: {aggression}")
        if aggression_int not in ALLOWED_AGGRESSION_LEVELS:
            raise ValueError(
                f"Invalid aggression level '{aggression}'. Allowed levels: {sorted(ALLOWED_AGGRESSION_LEVELS)}"
            )

        follow_redirect = str(opts.get("follow_redirect", "same-site")).strip().lower()
        if follow_redirect not in ALLOWED_REDIRECT_MODES:
            raise ValueError(
                f"Invalid follow_redirect '{follow_redirect}'. Allowed: {sorted(ALLOWED_REDIRECT_MODES)}"
            )

        max_threads = opts.get("max_threads", 1)
        try:
            threads_int = int(max_threads)
            if not (1 <= threads_int <= 5):
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError(f"max_threads must be an integer between 1 and 5, got: {max_threads}")

        return [
            settings.WHATWEB_PATH,
            "--quiet",
            "--color=never",
            "--no-errors",
            "--log-json=-",
            f"--aggression={aggression_int}",
            f"--follow-redirect={follow_redirect}",
            f"--max-threads={threads_int}",
            valid_url,
        ]

    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        return self._parser.parse(raw_output)
