import datetime
import shlex
import shutil
import socket
import ssl
import subprocess
import time
import uuid
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from app.core.config import settings
from app.modules.scans import save_raw_artifact, to_raw_bytes
from app.modules.scans.adapters.sslscan import SslscanAdapter
from app.modules.targets import ScopeManager


class TlsRunner:
    """
    TLS and SSL certificate inspector using Python's ssl module and SslscanAdapter.
    Optionally delegates to testssl.sh if installed and configured.
    """

    def __init__(
        self,
        testssl_path: Optional[str] = None,
        db: Optional[Session] = None,
        scan_id: Optional[uuid.UUID] = None,
        target_id: Optional[uuid.UUID] = None,
        sslscan_path: Optional[str] = None,
    ):
        self.testssl_path = testssl_path or settings.TESTSSL_PATH
        self.sslscan_path = sslscan_path or settings.SSLSCAN_PATH
        self.db = db
        self.scan_id = scan_id
        self.target_id = target_id

    def check_tls(self, host: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
        """
        Inspect TLS cipher, protocols, and certificate validity on target host and port.
        """
        result: Dict[str, Any] = {
            "host": host,
            "port": port,
            "https_available": False,
            "tls_status": "TLS/HTTPS not enabled",
            "accepted_protocols": [],
            "weak_ciphers": [],
            "is_expired": False,
            "not_after": None,
            "not_before": None,
            "is_self_signed": False,
            "hostname_mismatch": False,
            "subject": None,
            "issuer": None,
            "common_name": None,
            "san": [],
            "raw_output": "",
        }

        if self.db is not None and self.target_id is not None:
            ScopeManager(self.db).assert_in_scope(self.target_id, f"https://{host}:{port}")

        # Step 1: Probe HTTPS reachability and verified certificate
        verified_context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with verified_context.wrap_socket(sock, server_hostname=host) as ssock:
                    result["https_available"] = True
                    result["tls_status"] = "TLS/HTTPS enabled"
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    proto = ssock.version()
                    if proto:
                        result["accepted_protocols"].append(proto)

                    if cert:
                        self._extract_cert_details(cert, host, result)
                    result["raw_output"] = f"TLS Connection successful\nProtocol: {proto}\nCipher: {cipher}\nCert: {cert}"
                    self._run_sslscan(host, port, result)
                    return result

        except ssl.SSLCertVerificationError as cert_err:
            result["https_available"] = True
            result["tls_status"] = "TLS/HTTPS enabled"
            result["raw_output"] += f"Certificate verification error: {cert_err.verify_message} (code: {cert_err.verify_code})\n"
            err_msg = str(cert_err).lower()
            if "expired" in err_msg or "has expired" in cert_err.verify_message.lower():
                result["is_expired"] = True
            if "self-signed" in err_msg or "self signed" in err_msg or "unable to get local issuer" in err_msg:
                result["is_self_signed"] = True
            if "hostname" in err_msg or "doesn't match" in err_msg:
                result["hostname_mismatch"] = True

        except ssl.SSLError as ssl_err:
            if (
                getattr(ssl_err, "reason", None) == "WRONG_VERSION_NUMBER"
                or "WRONG_VERSION_NUMBER" in str(ssl_err)
            ):
                result["raw_output"] = (
                    f"TLS/HTTPS not enabled on {host}:{port}: endpoint did not speak TLS."
                )
                return result
            result["raw_output"] += f"TLS probe exception: {ssl_err}\n"

        except (socket.timeout, ConnectionRefusedError, socket.gaierror, OSError) as conn_err:
            result["raw_output"] = (
                f"TLS/HTTPS not enabled on {host}:{port}: could not establish TLS connection ({conn_err})."
            )
            return result
        except Exception as e:
            result["raw_output"] += f"TLS probe exception: {e}\n"

        # Step 2: If verification failed, connect unverified to read certificate fields
        unverified_context = ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with unverified_context.wrap_socket(sock, server_hostname=host) as ssock:
                    result["https_available"] = True
                    result["tls_status"] = "TLS/HTTPS enabled"
                    proto = ssock.version()
                    if proto and proto not in result["accepted_protocols"]:
                        result["accepted_protocols"].append(proto)
                    cert = ssock.getpeercert()
                    if cert:
                        self._extract_cert_details(cert, host, result)
        except Exception:
            pass

        if not result["https_available"]:
            if not result["raw_output"].strip():
                result["raw_output"] = f"TLS/HTTPS not enabled on {host}:{port}."
            return result

        # Step 3: Run sslscan for full protocol/cipher enumeration when TLS is active
        self._run_sslscan(host, port, result)

        # Step 4: Check for testssl.sh integration (skipped gracefully if absent)
        testssl_bin = shutil.which(self.testssl_path)
        if testssl_bin:
            cmd = [testssl_bin, "--fast", "--quiet", "--color", "0", f"{host}:{port}"]
            try:
                t_start = time.perf_counter()
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=False,
                    timeout=30,
                    shell=False,
                )
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                raw_stdout_bytes = to_raw_bytes(proc.stdout)
                raw_stderr_bytes = to_raw_bytes(proc.stderr)
                decoded_stdout = raw_stdout_bytes.decode("utf-8", errors="replace")
                if self.db is not None and self.scan_id is not None:
                    save_raw_artifact(
                        self.db,
                        scan_id=self.scan_id,
                        tool="testssl",
                        stdout_bytes=raw_stdout_bytes,
                        stderr_bytes=raw_stderr_bytes,
                        command=" ".join(shlex.quote(arg) for arg in cmd),
                        target_url=f"{host}:{port}",
                        exit_code=proc.returncode,
                        duration_ms=duration_ms,
                    )
                result["raw_output"] += f"\n[testssl.sh output]\n{decoded_stdout}"
            except Exception as testssl_err:
                result["raw_output"] += f"\n[testssl.sh error: {testssl_err}]\n"

        return result

    def _extract_cert_details(self, cert: Dict[str, Any], host: str, result: Dict[str, Any]) -> None:
        """Helper to extract expiry, SANs, and Common Name from ssl peer cert dict."""
        not_after_str = cert.get("notAfter")
        if not_after_str:
            result["not_after"] = not_after_str
            try:
                exp_date = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                if exp_date < datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
                    result["is_expired"] = True
            except Exception:
                pass

        result["not_before"] = cert.get("notBefore")

        # Extract Subject and Issuer
        subject_tuples = cert.get("subject", ())
        issuer_tuples = cert.get("issuer", ())
        result["subject"] = str(subject_tuples)
        result["issuer"] = str(issuer_tuples)

        if subject_tuples == issuer_tuples and subject_tuples:
            result["is_self_signed"] = True

        for rdn in subject_tuples:
            for k, v in rdn:
                if k == "commonName":
                    result["common_name"] = v

        # Extract Subject Alternative Names
        san_list = []
        for typ, name in cert.get("subjectAltName", ()):
            if typ.lower() == "dns":
                san_list.append(name)
        result["san"] = san_list

        # Hostname matching check if not already flagged
        if san_list:
            if not any(self._match_hostname(host, san) for san in san_list):
                result["hostname_mismatch"] = True
        elif result.get("common_name"):
            if not self._match_hostname(host, result["common_name"]):
                result["hostname_mismatch"] = True

    @staticmethod
    def _match_hostname(hostname: str, pattern: str) -> bool:
        """Evaluate hostname against certificate CN/SAN pattern including wildcards."""
        h = hostname.lower().strip()
        p = pattern.lower().strip()
        if h == p:
            return True
        if p.startswith("*."):
            suffix = p[2:]
            return h.endswith("." + suffix) or h == suffix
        return False

    def _run_sslscan(self, host: str, port: int, result: Dict[str, Any]) -> None:
        """Run SslscanAdapter against a verified-TLS endpoint and merge protocol/cipher details."""
        sslscan_bin = shutil.which(self.sslscan_path)
        if not sslscan_bin:
            return

        adapter = SslscanAdapter()
        cmd = adapter.build_command(host, {"port": port})
        cmd[0] = sslscan_bin
        try:
            t_start = time.perf_counter()
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=False,
                timeout=30,
                shell=False,
            )
            duration_ms = (time.perf_counter() - t_start) * 1000.0
            raw_stdout_bytes = to_raw_bytes(proc.stdout)
            raw_stderr_bytes = to_raw_bytes(proc.stderr)
            decoded_stdout = raw_stdout_bytes.decode("utf-8", errors="replace")
            if self.db is not None and self.scan_id is not None:
                save_raw_artifact(
                    self.db,
                    scan_id=self.scan_id,
                    tool="sslscan",
                    stdout_bytes=raw_stdout_bytes,
                    stderr_bytes=raw_stderr_bytes,
                    command=" ".join(shlex.quote(arg) for arg in cmd),
                    target_url=f"{host}:{port}",
                    exit_code=proc.returncode,
                    duration_ms=duration_ms,
                )
            if decoded_stdout.strip():
                try:
                    parsed_assets = adapter.parse(decoded_stdout)
                    for asset in parsed_assets:
                        if asset.get("type") != "service":
                            continue
                        details = asset.get("details") or {}
                        for proto in details.get("accepted_protocols", []):
                            if proto not in result["accepted_protocols"]:
                                result["accepted_protocols"].append(proto)
                        for wc in details.get("weak_ciphers", []):
                            if wc not in result["weak_ciphers"]:
                                result["weak_ciphers"].append(wc)
                        if details.get("expired"):
                            result["is_expired"] = True
                        if details.get("self_signed"):
                            result["is_self_signed"] = True
                        if not result.get("not_after") and details.get("not_after"):
                            result["not_after"] = details["not_after"]
                        if not result.get("subject") and details.get("certificate_subject"):
                            result["subject"] = details["certificate_subject"]
                        if not result.get("issuer") and details.get("certificate_issuer"):
                            result["issuer"] = details["certificate_issuer"]
                except ValueError:
                    pass
                result["raw_output"] += f"\n[sslscan output]\n{decoded_stdout}"
        except Exception as sslscan_err:
            result["raw_output"] += f"\n[sslscan error: {sslscan_err}]\n"
