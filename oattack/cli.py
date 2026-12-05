from .common import *  # noqa: F401,F403
from .fingerprint import WebFingerprinter
from .password import PasswordAuditor
from .recon import ReconEngine
from .report import export_report
from .sslcheck import SSLChecker
from .ui import C, banner, clear, color, disclaimer, pause, print_header, row, section, show_help
from .vuln import VulnScanner


_recon         = ReconEngine()


_vuln          = VulnScanner()


_pwd_audit     = PasswordAuditor()


_fingerprinter = WebFingerprinter()


_ssl_checker   = SSLChecker()




# ═══════════════════════════════════════════════════════════════
#   MODULES
# ═══════════════════════════════════════════════════════════════

def module_recon():
    print_header("Recon Engine — Subdomain & Port Discovery")
    disclaimer()
    target = input(color("\n  [»] Target domain (e.g. example.com): ", C.CYAN)).strip()
    target = re.sub(r'^https?://', '', target).strip("/")
    if not target:
        return
    result = _recon.run(target)
    _session.append({"type": "recon", "target": target, "result": result})
    section("Recon Summary")
    row("Open ports",  str(len(result["open_ports"])))
    row("Subdomains",  str(len(result["subdomains"])))
    row("Cert subs",   str(len(result["cert_subs"])))
    print()
    choice = input(color("  [?] Export? [J]SON / [N]o: ", C.YELLOW)).strip().upper()
    if choice == "J":
        export_report(result, "recon")




def module_vuln():
    print_header("Vulnerability Scanner — HTTP / Web Checks")
    disclaimer()
    target = input(color("\n  [»] Target URL or domain: ", C.CYAN)).strip()
    if not target:
        return
    result = _vuln.scan(target)
    _session.append({"type": "vuln", "target": target, "result": result})
    print()
    choice = input(color("  [?] Export? [J]SON / [N]o: ", C.YELLOW)).strip().upper()
    if choice == "J":
        export_report(result, "vuln")




def module_password():
    print_header("Password Auditor — Hash Crack & Strength Check")
    print()
    print("  " + color("[1]", C.GREEN) + "  Crack a hash (wordlist)")
    print("  " + color("[2]", C.GREEN) + "  Check password strength")
    print("  " + color("[3]", C.GREEN) + "  View default credentials list")
    print()
    choice = input(color("  [»] Option: ", C.CYAN)).strip()

    if choice == "1":
        hash_val = input(color("  [»] Hash value: ", C.CYAN)).strip()
        if not hash_val:
            return
        wl_path = input(color(
            "  [»] Wordlist path (Enter = built-in sample): ", C.CYAN
        )).strip().strip('"')
        wl = wl_path if wl_path and os.path.exists(wl_path) else None
        result = _pwd_audit.crack_hash(hash_val, wl)
        if result.get("error"):
            return
        _session.append({"type": "hash_crack", "result": result})
        print()
        ch = input(color("  [?] Export? [J]SON / [N]o: ", C.YELLOW)).strip().upper()
        if ch == "J":
            export_report(result, "hashcrack")

    elif choice == "2":
        pwd = input(color("  [»] Password to analyse: ", C.CYAN))
        if not pwd:
            return
        result = _pwd_audit.strength_check(pwd)
        _pwd_audit.print_strength(result)
        _session.append({"type": "pwd_strength", "result": result})

    elif choice == "3":
        svc = input(color(
            "  [»] Filter by service/user (Enter = all): ", C.CYAN
        )).strip()
        creds = _pwd_audit.default_creds_list(svc)
        section("Default Credentials — " + str(len(creds)) + " entries")
        print("  " + color("│", C.YELLOW) + "  " +
              color("USERNAME".ljust(18), C.DIM) +
              color("PASSWORD", C.DIM))
        print(color("  " + "─" * 42, C.DIM))
        for user, passwd in creds[:40]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(user.ljust(18), C.WHITE) +
                  color(passwd if passwd else "(empty)", C.YELLOW))




def module_fingerprint():
    print_header("Web Fingerprinter — CMS, WAF & Tech Stack")
    disclaimer()
    target = input(color("\n  [»] Target URL or domain: ", C.CYAN)).strip()
    if not target:
        return
    result = _fingerprinter.fingerprint(target)
    _session.append({"type": "fingerprint", "target": target, "result": result})
    section("Fingerprint Summary")
    cms = ", ".join(result["cms"]) if result["cms"] else "None detected"
    waf = ", ".join(result["waf"]) if result["waf"] else "None detected"
    row("CMS / Framework", cms,
        val_color=C.CYAN if result["cms"] else C.DIM)
    row("WAF / CDN",       waf,
        val_color=C.GREEN if result["waf"] else C.DIM)
    row("Server",          result["server"][:40] if result["server"] else "Hidden",
        val_color=C.YELLOW if result["server"] else C.GREEN)
    print()
    choice = input(color("  [?] Export? [J]SON / [N]o: ", C.YELLOW)).strip().upper()
    if choice == "J":
        export_report(result, "fingerprint")




def module_ssl():
    print_header("SSL/TLS Checker — Certificate & Config Analysis")
    target = input(color("\n  [»] Hostname (e.g. example.com): ", C.CYAN)).strip()
    target = re.sub(r'^https?://', '', target).strip("/").split("/")[0]
    if not target:
        return
    raw_port = input(color("  [»] Port [443]: ", C.CYAN)).strip()
    port = int(raw_port) if raw_port.isdigit() else 443
    result = _ssl_checker.check(target, port)
    _ssl_checker.print_result(result)
    _session.append({"type": "ssl", "target": target, "result": result})
    print()
    choice = input(color("  [?] Export? [J]SON / [N]o: ", C.YELLOW)).strip().upper()
    if choice == "J":
        export_report(result, "ssl")




def _menu_item(num, name, desc, clr, name_w):
    print("  " + color("[" + num + "]", clr) + "  " +
          color(name.ljust(name_w), C.WHITE) +
          color("  ─ " + desc, C.DIM))




def main_menu():
    while True:
        clear()
        banner()
        disclaimer()

        items = [
            ("1", "Recon",           "Subdomain, port scan, banners",       C.GREEN),
            ("2", "Vuln Scanner",    "HTTP headers, paths, CORS, redirect", C.GREEN),
            ("3", "Password Audit",  "Hash crack, strength, default creds", C.GREEN),
            ("4", "Web Fingerprint", "CMS, WAF, tech stack, cookies",       C.GREEN),
            ("5", "SSL/TLS Checker", "Certificate, expiry, weak ciphers",   C.GREEN),
        ]
        meta = [
            ("H", "Help",           "Usage & legal info",                   C.YELLOW),
            ("E", "Export Session", str(len(_session)) + " module(s) run",  C.YELLOW),
            ("0", "Exit",           "Quit OATTACK",                         C.RED),
        ]
        name_w = max(len(n) for _, n, _, _ in items + meta)
        for num, name, desc, clr in items:
            _menu_item(num, name, desc, clr, name_w)
        print()
        for num, name, desc, clr in meta:
            _menu_item(num, name, desc, clr, name_w)
        print()
        print(color("─" * 62, C.CYAN))

        choice = input(color("\n  [»] Select option: ", C.CYAN)).strip().upper()

        if choice == "0":
            print(color("\n  [✔] Goodbye! — owlsec.org\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice == "1":
            module_recon();        pause()
        elif choice == "2":
            module_vuln();         pause()
        elif choice == "3":
            module_password();     pause()
        elif choice == "4":
            module_fingerprint();  pause()
        elif choice == "5":
            module_ssl();          pause()
        elif choice == "E":
            if _session:
                export_report(_session, "session")
            else:
                print(color("  [!] No modules run yet.", C.YELLOW))
            pause()
        else:
            print(color("  [✘] Invalid option. Type H for help.", C.RED))
            pause()




def main():
    p = argparse.ArgumentParser(
        prog="OAttack",
        description="OATTACK — Pentest Toolkit v2.0 — owlsec.org"
    )
    p.add_argument("-r", "--recon",   help="Recon a domain")
    p.add_argument("-v", "--vuln",    help="Vuln scan a URL/domain")
    p.add_argument("-f", "--finger",  help="Web fingerprint a URL/domain")
    p.add_argument("-s", "--ssl",     help="SSL/TLS check a hostname")
    p.add_argument("--port",          type=int, default=443)
    p.add_argument("-o", "--output",  help="Save JSON report to this file")
    args = p.parse_args()

    reports = []
    if args.recon:
        r = _recon.run(args.recon)
        reports.append(("recon", r))
    if args.vuln:
        r = _vuln.scan(args.vuln)
        reports.append(("vuln", r))
    if args.finger:
        r = _fingerprinter.fingerprint(args.finger)
        reports.append(("fingerprint", r))
    if args.ssl:
        r = _ssl_checker.check(args.ssl, args.port)
        _ssl_checker.print_result(r)
        reports.append(("ssl", r))

    if not reports:
        main_menu()
        return

    if args.output:
        if len(reports) == 1:
            export_report(reports[0][1], reports[0][0], args.output)
        else:
            export_report(
                [{"type": a, "result": b} for a, b in reports],
                "session",
                args.output,
            )
