import pytest
from app.modules.scans import (
    validate_scan_target,
    validate_scan_url,
    validate_scan_host_port,
)
from app.modules.scans.adapters import (
    NmapAdapter,
    DnsAdapter,
    WhoisAdapter,
    WhatWebAdapter,
    SslscanAdapter,
    NiktoAdapter,
)


def test_target_validation_valid_inputs():
    """Verify standard legitimate targets pass validation."""
    assert validate_scan_target("localhost") == "localhost"
    assert validate_scan_target("127.0.0.1") == "127.0.0.1"
    assert validate_scan_target("::1") == "::1"
    assert validate_scan_target("192.168.1.100") == "192.168.1.100"
    assert validate_scan_target("api.example.com") == "api.example.com"
    assert validate_scan_target("http://localhost:3000") == "localhost"
    assert validate_scan_target("https://secure.example.com/api/v1") == "secure.example.com"
    assert validate_scan_target("127.0.0.1:8080") == "127.0.0.1"


@pytest.mark.parametrize(
    "malicious_target",
    [
        "localhost; rm -rf /",
        "127.0.0.1 && whoami",
        "example.com | cat /etc/passwd",
        "$(whoami).evil.com",
        "`id`.test.local",
        "127.0.0.1 > /dev/null",
        "127.0.0.1 < /tmp/input",
        "test (injection)",
        "host!name",
        "host'name",
        'host"name',
        "host\\name",
        "host\nname",
        "host\rname",
        "host\tname",
        "host name with space",
    ],
)
def test_target_validation_shell_metacharacters_rejected(malicious_target: str):
    """Verify any target containing shell metacharacters or whitespace is rejected."""
    with pytest.raises(ValueError, match="forbidden shell metacharacters or whitespace"):
        validate_scan_target(malicious_target)


@pytest.mark.parametrize(
    "flag_target",
    [
        "-A",
        "--script=vuln",
        "-sS",
        "-oX /tmp/pwn",
        "-T5",
        "--version-all",
    ],
)
def test_target_validation_flag_injection_rejected(flag_target: str):
    """Verify target starting with '-' is rejected to prevent flag injection."""
    with pytest.raises(ValueError, match="cannot start with '-'"):
        validate_scan_target(flag_target)


def test_nmap_adapter_safe_command_generation():
    """Verify Nmap adapter builds safe command argv without string concatenation."""
    adapter = NmapAdapter()
    argv = adapter.build_command("192.168.1.1", {"top_ports": 50, "timing": "-T3", "service_version": True})

    assert isinstance(argv, list)
    assert "-sV" in argv
    assert "-oX" in argv
    assert "-" in argv
    assert "-T3" in argv
    assert "--top-ports" in argv
    assert "50" in argv
    assert argv[-1] == "192.168.1.1"


@pytest.mark.parametrize(
    "disallowed_options",
    [
        {"arbitrary_flag": "-A"},
        {"timing": "-T5"},  # Aggressive T5 is disallowed
        {"top_ports": 99999},  # Exceeds max 1000
        {"top_ports": True},  # Bool is not a valid top_ports int
        {"ports": "80; rm -rf /"},  # Metacharacters in port range
        {"ports": "1-65535"},  # Exceeds NMAP_MAX_CUSTOM_PORTS
        {"ports": "0-99999999"},  # Out of valid port bounds 1-65535
        {"ports": "443-80"},  # Inverted range
        {"ports": "1-600,601-1001"},  # Total unique ports > 1000
        {"ports": ",".join(["80"] * 1001)},  # Excessive item count
        {"script": "vuln"},  # Scripts disallowed in safe profile
    ],
)
def test_nmap_adapter_disallowed_options_rejected(disallowed_options: dict):
    """Verify unsafe or unapproved options are rejected with ValueError."""
    adapter = NmapAdapter()
    with pytest.raises(ValueError):
        adapter.build_command("localhost", disallowed_options)


def test_nmap_adapter_custom_ports_deduplicates_overlaps_and_allows_small_list():
    """Verify overlapping/duplicate custom ports are deduplicated and valid small lists succeed."""
    adapter = NmapAdapter()

    argv_dups = adapter.build_command("127.0.0.1", {"ports": "80,80,80"})
    assert "-p" in argv_dups
    assert argv_dups[argv_dups.index("-p") + 1] == "80,80,80"

    argv_overlap = adapter.build_command("127.0.0.1", {"ports": "1-600,300-1000"})
    assert "-p" in argv_overlap
    assert argv_overlap[argv_overlap.index("-p") + 1] == "1-600,300-1000"

    argv_small = adapter.build_command("127.0.0.1", {"ports": "22,80,443,8000-8010"})
    assert "-p" in argv_small
    assert argv_small[argv_small.index("-p") + 1] == "22,80,443,8000-8010"


def test_dns_adapter_disallowed_record_types():
    """Verify DNS adapter rejects unauthorized record types."""
    adapter = DnsAdapter()
    with pytest.raises(ValueError, match="Disallowed DNS record type"):
        adapter.build_command("example.com", {"record_types": ["AXFR"]})

    with pytest.raises(ValueError, match="Disallowed DNS record type"):
        adapter.build_command("example.com", {"record_type": "EVIL"})


def test_dns_adapter_uses_separate_queries_and_reverse_lookup(monkeypatch):
    adapter = DnsAdapter()
    monkeypatch.setattr(adapter, "resolve_executable", lambda: "dig")

    commands = adapter.build_commands("juice-shop")
    assert [command[2] for command in commands] == ["A", "AAAA", "NS", "MX", "TXT"]
    assert all("ANY" not in command for command in commands)

    reverse = adapter.build_commands("172.18.0.10")
    assert reverse == [["dig", "-x", "172.18.0.10", "+noall", "+answer"]]


def test_dns_parser_deduplicates_host_addresses():
    from app.modules.recon import DnsParser

    raw_output = (
        "juice-shop. 60 IN A 172.18.0.10\n"
        "juice-shop. 60 IN A 172.18.0.10\n"
        "juice-shop. 60 IN AAAA fd00::10\n"
    )
    assets = DnsParser().parse(raw_output)
    assert [(asset["type"], asset["value"]) for asset in assets] == [
        ("host", "172.18.0.10"),
        ("host", "fd00::10"),
    ]


def test_url_and_host_port_validators():
    assert validate_scan_url("http://juice-shop:3000") == "http://juice-shop:3000"
    assert validate_scan_url("localhost:8080") == "http://localhost:8080"
    assert validate_scan_url("example.com") == "http://example.com"
    assert validate_scan_host_port("https://example.com:8443") == ("example.com", 8443)
    assert validate_scan_host_port("http://juice-shop:3000") == ("juice-shop", 3000)
    assert validate_scan_host_port("example.com") == ("example.com", 443)

    with pytest.raises(ValueError, match="Credentials"):
        validate_scan_url("http://user:pass@localhost:3000")
    with pytest.raises(ValueError, match="between 1 and 65535"):
        validate_scan_host_port("localhost", explicit_port=70000)


def test_additional_scan_adapters_safe_commands_and_option_allowlists():
    whois_cmd = WhoisAdapter().build_command("http://example.com")
    assert whois_cmd[-1] == "example.com"
    with pytest.raises(ValueError, match="Disallowed WHOIS"):
        WhoisAdapter().build_command("example.com", {"arbitrary": True})

    whatweb_cmd = WhatWebAdapter().build_command("http://juice-shop:3000", {"aggression": 1, "follow_redirect": "same-site"})
    assert "--log-json=-" in whatweb_cmd
    assert whatweb_cmd[-1] == "http://juice-shop:3000"
    with pytest.raises(ValueError, match="aggression"):
        WhatWebAdapter().build_command("http://juice-shop:3000", {"aggression": 4})
    with pytest.raises(ValueError, match="follow_redirect"):
        WhatWebAdapter().build_command("http://juice-shop:3000", {"follow_redirect": "always"})

    sslscan_cmd = SslscanAdapter().build_command("https://app.local:8443", {"show_sigs": True})
    assert "--xml=-" in sslscan_cmd
    assert "--show-sigs" in sslscan_cmd
    assert sslscan_cmd[-1] == "app.local:8443"
    with pytest.raises(ValueError, match="Disallowed sslscan"):
        SslscanAdapter().build_command("app.local", {"raw_flag": "--tls10"})

    nikto_cmd = NiktoAdapter().build_command("http://juice-shop:3000", {"tuning": "123b", "max_time": 30})
    assert "-Format" in nikto_cmd and "json" in nikto_cmd
    assert "-maxtime" in nikto_cmd and "30s" in nikto_cmd
    with pytest.raises(ValueError, match="Nikto tuning"):
        NiktoAdapter().build_command("http://juice-shop:3000", {"tuning": "a"})
    with pytest.raises(ValueError, match="max_time"):
        NiktoAdapter().build_command("http://juice-shop:3000", {"max_time": 999})
