from .common import *  # noqa: F401,F403
from .net import http_get
from .ui import C, color, row, section




# ═══════════════════════════════════════════════════════════════
#   VULNERABILITY SCANNER
# ═══════════════════════════════════════════════════════════════

class VulnScanner:
    """
    Passive/non-destructive vulnerability checks.
    HTTP headers, misconfigs, information disclosure.
    """

    SECURITY_HEADERS = [
        ("Strict-Transport-Security", "HSTS",          True),
        ("Content-Security-Policy",   "CSP",           True),
        ("X-Frame-Options",           "Clickjacking",  True),
        ("X-Content-Type-Options",    "MIME sniff",    True),
        ("X-XSS-Protection",          "XSS filter",    False),
        ("Referrer-Policy",           "Referrer leak", True),
        ("Permissions-Policy",        "Feature policy",True),
        ("Cross-Origin-Opener-Policy","COOP",          True),
    ]

    LEAK_HEADERS = [
        "Server", "X-Powered-By", "X-AspNet-Version",
        "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache",
        "Via", "X-Backend-Server",
    ]

    SENSITIVE_PATHS = [
        "/.git/config",       "/.env",              "/wp-config.php.bak",
        "/config.php",        "/phpinfo.php",        "/.htaccess",
        "/web.config",        "/backup.zip",         "/backup.tar.gz",
        "/db.sql",            "/dump.sql",           "/robots.txt",
        "/sitemap.xml",       "/.DS_Store",          "/crossdomain.xml",
        "/server-status",     "/server-info",        "/.well-known/security.txt",
        "/admin/",            "/administrator/",     "/phpmyadmin/",
        "/wp-admin/",         "/wp-login.php",       "/xmlrpc.php",
        "/api/v1/",           "/api/swagger.json",   "/api-docs",
        "/.git/HEAD",         "/.svn/entries",       "/Dockerfile",
        "/docker-compose.yml","/.travis.yml",        "/package.json",
    ]

    def scan(self, target):
        result = {
            "target":           target,
            "base_url":         "",
            "status_code":      0,
            "missing_headers":  [],
            "leak_headers":     [],
            "exposed_paths":    [],
            "cors_issue":       False,
            "open_redirect":    False,
            "server_info":      "",
            "findings":         [],
        }

        if target.startswith("http"):
            base = target
        else:
            base = "https://" + target

        result["base_url"] = base

        section("HTTP Security Headers")
        body, headers, code = http_get(base)
        result["status_code"] = code

        if code == 0:
            host = target.replace("https://", "").replace("http://", "")
            base = "http://" + host
            body, headers, code = http_get(base)
            result["status_code"] = code
            result["base_url"] = base

        if code == 0:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] Target unreachable.", C.RED))
            return result

        headers_lower = headers

        row("URL",    base)
        row("Status", str(code),
            val_color=C.GREEN if code < 400 else C.RED)

        print()
        print("  " + color("│", C.YELLOW) + "  " +
              color("HEADER".ljust(34), C.DIM) +
              color("STATUS".ljust(12), C.DIM) +
              color("VALUE", C.DIM))
        print(color("  " + "─" * 72, C.DIM))

        for header, label, required in self.SECURITY_HEADERS:
            val = headers_lower.get(header.lower(), "")
            if val:
                status_str = "present"
                status_clr = C.GREEN
            else:
                status_str = "MISSING"
                status_clr = C.RED if required else C.YELLOW
                if required:
                    result["missing_headers"].append(header)
                    result["findings"].append({
                        "severity": "medium",
                        "finding":  "Missing header: " + header,
                    })
            display_label = (header + " (" + label + ")")[:33].ljust(34)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(display_label, C.WHITE) +
                  color(status_str.ljust(12), status_clr) +
                  color(val[:28], C.DIM))

        section("Information Disclosure Headers")
        any_leak = False
        for lh in self.LEAK_HEADERS:
            val = headers_lower.get(lh.lower(), "")
            if val:
                any_leak = True
                result["leak_headers"].append({lh: val})
                result["findings"].append({
                    "severity": "low",
                    "finding":  "Info leak — " + lh + ": " + val[:50],
                })
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[!]", C.YELLOW) + "  " +
                      color(lh.ljust(26), C.WHITE) +
                      color(val[:40], C.YELLOW))
                if lh == "Server":
                    result["server_info"] = val
        if not any_leak:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No server info leaked in headers.", C.GREEN))

        section("CORS Configuration")
        cors_origin = headers_lower.get("access-control-allow-origin", "")
        if cors_origin == "*":
            result["cors_issue"] = True
            result["findings"].append({
                "severity": "high",
                "finding":  "CORS wildcard (*) — any origin allowed",
            })
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!]", C.RED) + "  " +
                  color("Access-Control-Allow-Origin: *  (wildcard)", C.RED))
        elif cors_origin:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[i]", C.CYAN) + "  " +
                  color("ACAO: " + cors_origin[:50], C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No CORS header set.", C.DIM))

        section("Sensitive Path Exposure Check")
        print("  " + color("│", C.YELLOW) + "  " +
              color("Checking " + str(len(self.SENSITIVE_PATHS)) + " paths...", C.DIM))
        exposed = []

        def _check_path(path):
            url = base.rstrip("/") + path
            _, _, scode = http_get(url, timeout=4)
            return path, scode

        with ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(_check_path, p) for p in self.SENSITIVE_PATHS]
            path_results = [fut.result() for fut in as_completed(futs)]

        for path, scode in sorted(path_results, key=lambda x: x[0]):
            if scode == 200:
                exposed.append({"path": path, "code": scode, "severity": "critical"})
                result["exposed_paths"].append({"path": path, "code": scode})
                result["findings"].append({
                    "severity": "critical",
                    "finding":  "Exposed: " + path + " (200)",
                })
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[200]", C.RED) + "  " +
                      color(path, C.WHITE))
            elif scode == 403:
                exposed.append({"path": path, "code": scode, "severity": "info"})
                result["exposed_paths"].append({"path": path, "code": scode})
                result["findings"].append({
                    "severity": "info",
                    "finding":  "Forbidden (exists?): " + path + " (403)",
                })
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[403]", C.YELLOW) + "  " +
                      color(path, C.WHITE))

        if not exposed:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No sensitive paths exposed.", C.GREEN))

        section("Open Redirect Check")
        test_url = base.rstrip("/") + "/?redirect=https://evil.example"
        _, rh, rcode = http_get(test_url, timeout=4, follow=False)
        loc = rh.get("location", "")
        if "evil.example" in loc.lower():
            result["open_redirect"] = True
            result["findings"].append({
                "severity": "high",
                "finding":  "Open redirect detected — redirects to arbitrary URL",
            })
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!]", C.RED) + "  " +
                  color("Open redirect confirmed: " + loc[:50], C.RED))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No open redirect detected.", C.GREEN))

        section("Findings Summary")
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            result["findings"],
            key=lambda x: sev_order.get(x.get("severity", "info"), 4)
        )
        if sorted_findings:
            for f in sorted_findings:
                sev = f.get("severity", "info")
                clr = (C.RED + C.BOLD if sev == "critical" else
                       C.RED         if sev == "high"     else
                       C.YELLOW      if sev == "medium"   else
                       C.DIM)
                tag = "[" + sev.upper()[:4] + "]"
                print("  " + color("│", C.YELLOW) + "  " +
                      color(tag.ljust(8), clr) + "  " +
                      color(f.get("finding", "")[:55], C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No significant findings.", C.GREEN))

        return result
