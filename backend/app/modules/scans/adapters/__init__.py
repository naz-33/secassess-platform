"""Pluggable scanner execution adapters."""
from app.modules.scans.adapters.base import ToolAdapter
from app.modules.scans.adapters.nmap import NmapAdapter
from app.modules.scans.adapters.dns import DnsAdapter, is_ip_or_localhost
from app.modules.scans.adapters.whois import WhoisAdapter
from app.modules.scans.adapters.whatweb import WhatWebAdapter
from app.modules.scans.adapters.sslscan import SslscanAdapter
from app.modules.scans.adapters.nikto import NiktoAdapter

__all__ = [
    "ToolAdapter",
    "NmapAdapter",
    "DnsAdapter",
    "WhoisAdapter",
    "WhatWebAdapter",
    "SslscanAdapter",
    "NiktoAdapter",
    "is_ip_or_localhost",
]

