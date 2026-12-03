from pathlib import Path
import pytest
from app.modules.recon import (
    NmapParser,
    DnsParser,
    WhoisParser,
    WhatWebParser,
    SslscanParser,
    NiktoParser,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_nmap_parser_with_open_ports():
    """Verify Nmap parser correctly extracts hosts, open ports, and service metadata."""
    xml_content = (FIXTURES_DIR / "nmap_open_ports.xml").read_text(encoding="utf-8")
    parser = NmapParser()
    assets = parser.parse(xml_content)

    assert len(assets) >= 4

    # Check host asset
    hosts = [a for a in assets if a["type"] == "host"]
    assert len(hosts) == 1
    assert hosts[0]["value"] == "192.168.1.50"
    assert hosts[0]["details"]["hostname"] == "web-server.local"
    assert hosts[0]["details"]["state"] == "up"

    # Check open ports (port 22 and 80 open; port 443 was closed)
    ports = [a for a in assets if a["type"] == "port"]
    assert len(ports) == 2
    port_vals = {p["value"] for p in ports}
    assert "22/tcp" in port_vals
    assert "80/tcp" in port_vals
    assert "443/tcp" not in port_vals

    # Check services metadata
    services = [a for a in assets if a["type"] == "service"]
    assert len(services) == 2
    srv_names = {s["details"]["name"] for s in services}
    assert "ssh" in srv_names
    assert "http" in srv_names

    # Check product/version in details
    nginx_srv = next(s for s in services if s["details"]["name"] == "http")
    assert nginx_srv["details"]["product"] == "nginx"
    assert nginx_srv["details"]["version"] == "1.18.0"


def test_nmap_parser_empty_or_down():
    """Verify parser handles scan with no open ports without error."""
    xml_content = (FIXTURES_DIR / "nmap_empty.xml").read_text(encoding="utf-8")
    parser = NmapParser()
    assets = parser.parse(xml_content)

    # Only host entry might exist or empty list; ports and services must be 0
    ports = [a for a in assets if a["type"] == "port"]
    services = [a for a in assets if a["type"] == "service"]
    assert len(ports) == 0
    assert len(services) == 0


def test_nmap_parser_malformed_xml():
    """Verify malformed XML raises ValueError."""
    xml_content = (FIXTURES_DIR / "nmap_malformed.xml").read_text(encoding="utf-8")
    parser = NmapParser()
    with pytest.raises(ValueError, match="Failed to parse Nmap XML"):
        parser.parse(xml_content)


def test_nmap_parser_prefers_http_for_table_guess_on_tcp_3000():
    xml_content = (FIXTURES_DIR / "nmap_open_ports.xml").read_text(encoding="utf-8")
    xml_content = (
        xml_content.replace('portid="80"', 'portid="3000"')
        .replace(
            '<service name="http" product="nginx" version="1.18.0" extrainfo="Ubuntu" method="probed"/>',
            '<service name="hbci" method="table"/>',
        )
    )

    assets = NmapParser().parse(xml_content)
    service = next(asset for asset in assets if asset["type"] == "service" and asset["value"].endswith(":3000"))

    assert service["value"] == "http:3000"
    assert service["details"]["name"] == "http"


def test_dns_parser_dig_records():
    """Verify DNS parser extracts records into host and service asset dicts."""
    dig_content = (FIXTURES_DIR / "dig_sample.txt").read_text(encoding="utf-8")
    parser = DnsParser()
    assets = parser.parse(dig_content)

    assert len(assets) == 6

    # Verify A record
    a_rec = next(a for a in assets if a["details"].get("record_type") == "A")
    assert a_rec["type"] == "host"
    assert a_rec["value"] == "93.184.216.34"
    assert a_rec["details"]["name"] == "example.com"
    assert a_rec["details"]["ttl"] == 300

    # Verify MX service record
    mx_rec = next(a for a in assets if a["details"].get("record_type") == "MX")
    assert mx_rec["type"] == "service"
    assert "mail.example.com." in mx_rec["details"]["value"]

    # Verify TXT service record
    txt_rec = next(a for a in assets if a["details"].get("record_type") == "TXT")
    assert txt_rec["type"] == "service"
    assert "v=spf1 -all" in txt_rec["details"]["value"]


def test_dns_parser_localhost_mode():
    """Verify DNS parser returns clean empty list when localhost notice is encountered."""
    parser = DnsParser()
    notice = "No DNS records for this target type (localhost or IP address)."
    assets = parser.parse(notice)
    assert assets == []


def test_whois_parser_extracts_domain_and_nameservers():
    raw_whois = """
    Domain Name: EXAMPLE.COM
    Registrar: Example Registrar LLC
    Registrant Organization: Example Corp
    Registrant Country: US
    Creation Date: 2020-01-01T00:00:00Z
    Registry Expiry Date: 2028-01-01T00:00:00Z
    Name Server: NS1.EXAMPLE.COM
    Name Server: NS2.EXAMPLE.COM
    """
    assets = WhoisParser().parse(raw_whois)
    hosts = [a for a in assets if a["type"] == "host"]
    services = [a for a in assets if a["type"] == "service"]

    assert len(hosts) == 1
    assert hosts[0]["value"] == "example.com"
    assert hosts[0]["details"]["registrar"] == "Example Registrar LLC"
    assert hosts[0]["details"]["organization"] == "Example Corp"
    assert {s["value"] for s in services} == {"NS:ns1.example.com", "NS:ns2.example.com"}
    assert WhoisParser().parse("No match for domain \"LOCALHOST\".") == []


def test_whatweb_parser_extracts_endpoints_hosts_and_services():
    raw_json = """
    [
      {
        "target": "http://localhost:3000",
        "http_status": 200,
        "plugins": {
          "Title": {"string": ["OWASP Juice Shop"]},
          "HTTPServer": {"string": ["Express"]},
          "IP": {"string": ["127.0.0.1"]},
          "Angular": {"version": ["17.0.0"]}
        }
      }
    ]
    """
    assets = WhatWebParser().parse(raw_json)
    endpoints = [a for a in assets if a["type"] == "endpoint"]
    hosts = [a for a in assets if a["type"] == "host"]
    services = [a for a in assets if a["type"] == "service"]

    assert len(endpoints) == 1
    assert endpoints[0]["value"] == "http://localhost:3000"
    assert endpoints[0]["details"]["http_status"] == 200
    assert endpoints[0]["details"]["title"] == "OWASP Juice Shop"
    assert hosts[0]["value"] == "127.0.0.1"
    assert {s["value"] for s in services} == {"whatweb:HTTPServer:Express", "whatweb:Angular:17.0.0"}

    with pytest.raises(ValueError, match="Failed to parse WhatWeb JSON"):
        WhatWebParser().parse("{not-valid-json")


def test_sslscan_parser_extracts_protocols_weak_ciphers_and_cert():
    raw_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <document>
      <ssltest host="app.local" port="8443">
        <protocol type="tls" version="1.0" enabled="1" />
        <protocol type="tls" version="1.2" enabled="1" />
        <cipher status="accepted" sslversion="TLSv1.0" bits="128" cipher="RC4-SHA" />
        <cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384" />
        <certificate>
          <subject>CN=app.local</subject>
          <issuer>CN=app.local</issuer>
          <not-valid-after>2030-01-01</not-valid-after>
          <self-signed>true</self-signed>
          <expired>false</expired>
        </certificate>
      </ssltest>
    </document>
    """
    assets = SslscanParser().parse(raw_xml)
    services = [a for a in assets if a["type"] == "service"]
    assert len(services) == 1
    tls_srv = services[0]
    assert tls_srv["value"] == "tls:8443"
    assert "TLSv1.0" in tls_srv["details"]["deprecated_protocols"]
    assert "TLSv1.0:RC4-SHA" in tls_srv["details"]["weak_ciphers"]
    assert tls_srv["details"]["self_signed"] is True

    with pytest.raises(ValueError, match="Failed to parse sslscan XML"):
        SslscanParser().parse("<ssltest><broken")


def test_nikto_parser_extracts_banner_and_endpoints():
    raw_json = """
    {
      "host": "localhost",
      "ip": "127.0.0.1",
      "port": "3000",
      "banner": "Express",
      "vulnerabilities": [
        {
          "id": "999990",
          "OSVDB": "0",
          "method": "GET",
          "url": "/ftp",
          "msg": "Directory indexing found."
        }
      ]
    }
    """
    assets = NiktoParser().parse(raw_json)
    endpoints = [a for a in assets if a["type"] == "endpoint"]
    services = [a for a in assets if a["type"] == "service"]
    assert services[0]["value"] == "http:3000"
    assert services[0]["details"]["banner"] == "Express"
    assert endpoints[0]["value"] == "http://localhost:3000/ftp"
    assert endpoints[0]["details"]["nikto_id"] == "999990"

    with pytest.raises(ValueError, match="Failed to parse Nikto JSON"):
        NiktoParser().parse("{bad-json")
