from .common import *  # noqa: F401,F403
from .ui import C, color, row, section




# ═══════════════════════════════════════════════════════════════
#   SSL/TLS CHECKER
# ═══════════════════════════════════════════════════════════════

class SSLChecker:
    """
    Checks SSL/TLS certificate validity, expiry, and
    basic configuration issues.
    """

    WEAK_PROTOS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]

    def _parse_cert(self, cert, result):
        if not cert:
            return
        subj = dict(x[0] for x in cert.get("subject", []))
        result["subject"] = subj.get("commonName", "")
        iss = dict(x[0] for x in cert.get("issuer", []))
        result["issuer"] = iss.get("organizationName", iss.get("commonName", ""))
        for typ, val in cert.get("subjectAltName", []):
            if typ == "DNS":
                result["san"].append(val)
        nb = cert.get("notBefore", "")
        na = cert.get("notAfter",  "")
        result["not_before"] = nb
        result["not_after"]  = na
        if na:
            try:
                exp_dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
                now = datetime.datetime.utcnow()
                days_left = (exp_dt - now).days
                result["days_left"]      = days_left
                result["expired"]        = days_left < 0
                result["expiring_soon"]  = 0 <= days_left <= 30
            except Exception:
                pass
        result["self_signed"] = (
            subj.get("commonName", "") != "" and
            subj.get("commonName", "") == iss.get("commonName", "")
        )

    def _fill_from_socket(self, ssock, result):
        result["proto"]  = ssock.version() or ""
        cipher_info      = ssock.cipher()
        result["cipher"] = cipher_info[0] if cipher_info else ""
        cert = ssock.getpeercert()
        self._parse_cert(cert, result)

    def _fill_unverified(self, host, port, result):
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        ctx2.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx2.wrap_socket(sock, server_hostname=host) as ssock:
                self._fill_from_socket(ssock, result)
        if result["subject"]:
            return
        try:
            pem = ssl.get_server_certificate((host, port), timeout=8)
        except Exception:
            return
        try:
            proc = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-issuer",
                 "-dates", "-ext", "subjectAltName"],
                input=pem, capture_output=True, text=True, timeout=6,
            )
            text = (proc.stdout or "") + (proc.stderr or "")
            for line in text.splitlines():
                if line.startswith("subject="):
                    m = re.search(r"CN\s*=\s*([^,/]+)", line)
                    if m:
                        result["subject"] = m.group(1).strip()
                elif line.startswith("issuer="):
                    m = re.search(r"O\s*=\s*([^,/]+)", line) or re.search(r"CN\s*=\s*([^,/]+)", line)
                    if m:
                        result["issuer"] = m.group(1).strip()
                elif line.startswith("notBefore="):
                    result["not_before"] = line.split("=", 1)[1].strip()
                elif line.startswith("notAfter="):
                    result["not_after"] = line.split("=", 1)[1].strip()
                    try:
                        exp_dt = datetime.datetime.strptime(
                            result["not_after"], "%b %d %H:%M:%S %Y %Z"
                        )
                        days_left = (exp_dt - datetime.datetime.utcnow()).days
                        result["days_left"]     = days_left
                        result["expired"]       = days_left < 0
                        result["expiring_soon"] = 0 <= days_left <= 30
                    except Exception:
                        pass
                elif "DNS:" in line:
                    result["san"].extend(re.findall(r"DNS:([^,\s]+)", line))
        except Exception:
            pass

    def check(self, host, port=443):
        result = {
            "host":         host,
            "port":         port,
            "connected":    False,
            "subject":      "",
            "issuer":       "",
            "san":          [],
            "not_before":   "",
            "not_after":    "",
            "days_left":    0,
            "expired":      False,
            "expiring_soon":False,
            "self_signed":  False,
            "proto":        "",
            "cipher":       "",
            "findings":     [],
        }

        section("Connecting to " + host + ":" + str(port))
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode    = ssl.CERT_REQUIRED
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["connected"] = True
                    self._fill_from_socket(ssock, result)
        except ssl.SSLCertVerificationError as e:
            result["connected"] = True
            result["findings"].append({
                "severity": "critical",
                "finding":  "Certificate verification failed: " + str(e)[:60],
            })
            try:
                self._fill_unverified(host, port, result)
            except Exception:
                pass
        except Exception as e:
            result["findings"].append({
                "severity": "high",
                "finding":  "Connection failed: " + str(e)[:60],
            })
            return result

        if result["expired"]:
            result["findings"].append({
                "severity": "critical",
                "finding":  "Certificate EXPIRED",
            })
        if result["expiring_soon"]:
            result["findings"].append({
                "severity": "high",
                "finding":  "Certificate expiring in " + str(result["days_left"]) + " days",
            })
        if result["self_signed"]:
            result["findings"].append({
                "severity": "medium",
                "finding":  "Self-signed certificate",
            })
        proto = result["proto"]
        for weak in self.WEAK_PROTOS:
            if weak in proto:
                result["findings"].append({
                    "severity": "critical",
                    "finding":  "Weak protocol in use: " + proto,
                })
                break
        cipher = result["cipher"]
        weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]
        for wc in weak_ciphers:
            if wc.upper() in cipher.upper():
                result["findings"].append({
                    "severity": "high",
                    "finding":  "Weak cipher: " + cipher[:40],
                })
                break

        return result

    def print_result(self, r):
        section("Certificate Details")
        row("Host",       r["host"])
        row("Port",       str(r["port"]))
        row("Subject CN", r["subject"][:55] if r["subject"] else "—")
        row("Issuer",     r["issuer"][:55]  if r["issuer"]  else "—")

        if r["san"]:
            row("SAN", ", ".join(r["san"][:5]))
            if len(r["san"]) > 5:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("         +" + str(len(r["san"])-5) + " more SANs", C.DIM))

        row("Valid From",  r["not_before"][:24] if r["not_before"] else "—")
        row("Valid Until", r["not_after"][:24]  if r["not_after"]  else "—")

        days_left = r.get("days_left", 0)
        dl_clr    = (C.RED + C.BOLD if r["expired"] else
                     C.RED         if r["expiring_soon"] else
                     C.GREEN)
        dl_str    = ("EXPIRED" if r["expired"] else
                     str(days_left) + " days remaining")
        row("Expiry",     dl_str, val_color=dl_clr)

        section("TLS Configuration")
        row("Protocol", r["proto"] if r["proto"] else "—",
            val_color=C.GREEN if "TLSv1.3" in r["proto"] or "TLSv1.2" in r["proto"]
                      else C.RED)
        row("Cipher",   r["cipher"][:50] if r["cipher"] else "—")
        row("Self-signed",
            "Yes" if r["self_signed"] else "No",
            val_color=C.YELLOW if r["self_signed"] else C.GREEN)

        findings = r.get("findings", [])
        section("SSL/TLS Findings")
        if findings:
            for f in findings:
                sev = f.get("severity", "info")
                clr = (C.RED + C.BOLD if sev == "critical" else
                       C.RED         if sev == "high"     else C.YELLOW)
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[" + sev.upper()[:4] + "]", clr) + "  " +
                      color(f.get("finding", "")[:55], C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No SSL/TLS issues found.", C.GREEN))
