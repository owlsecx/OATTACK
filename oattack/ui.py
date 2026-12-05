from .common import *  # noqa: F401,F403



# ─── COLORS ──────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"



def color(text, clr):
    return clr + str(text) + C.RESET



# ─── BANNER ──────────────────────────────────────────────────
def banner():
    print(color(r"""
   ██████╗  █████╗ ████████╗████████╗ █████╗  ██████╗██╗  ██╗
  ██╔═══██╗██╔══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔════╝██║ ██╔╝
  ██║   ██║███████║   ██║      ██║   ███████║██║     █████╔╝
  ██║   ██║██╔══██║   ██║      ██║   ██╔══██║██║     ██╔═██╗
  ╚██████╔╝██║  ██║   ██║      ██║   ██║  ██║╚██████╗██║  ██╗
   ╚═════╝ ╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
""", C.CYAN))
    print(color("        Pentest Toolkit  v2.0", C.MAGENTA))
    print(color("   Recon | Vuln Scan | Password Audit | Web Fingerprint", C.WHITE))
    print()
    print(color("  Author  : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 62, C.CYAN))
    print()



def _box_line(inner: str, border_clr, text_clr) -> None:
    text = inner[:HELP_INNER].ljust(HELP_INNER)
    print(color("║", border_clr) + color(text, text_clr) + color("║", border_clr))



def disclaimer():
    print(color("╔" + "═" * HELP_INNER + "╗", C.YELLOW))
    _box_line("  [!] FOR AUTHORIZED SECURITY TESTING ONLY".ljust(HELP_INNER),
              C.YELLOW, C.BOLD + C.YELLOW)
    _box_line("  Use only on systems you own or have written consent".ljust(HELP_INNER),
              C.YELLOW, C.WHITE)
    print(color("╚" + "═" * HELP_INNER + "╝", C.YELLOW))
    print()



# ─── HELP ────────────────────────────────────────────────────
def show_help():
    print()
    print(color("╔" + "═" * HELP_INNER + "╗", C.CYAN))
    _box_line("OATTACK — Help & Usage".center(HELP_INNER), C.CYAN, C.BOLD + C.WHITE)
    print(color("╠" + "═" * HELP_INNER + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "OATTACK is a pentest toolkit for authorized security",
            "assessments. Covers reconnaissance, vulnerability",
            "scanning, password auditing, and web fingerprinting.",
        ]),
        ("MENU OPTIONS", [
            "[1]  Recon           — Subdomain, ports, banners",
            "[2]  Vuln Scanner    — Headers, paths, CORS, redirect",
            "[3]  Password Audit  — Wordlist crack, strength check",
            "[4]  Web Fingerprint — CMS, WAF, tech stack detection",
            "[5]  SSL/TLS Checker — Cert info, expiry, weak configs",
            "[H]  Help            — This help page",
            "[E]  Export Session  — Save all module results (JSON)",
            "[0]  Exit            — Quit OATTACK",
        ]),
        ("RECON", [
            "Subdomain enumeration from wordlist + crt.sh.",
            "Threaded TCP port scan with service banners.",
            "Hostname resolution and reverse DNS lookup.",
            "Skips subdomain brute-force when target is an IP.",
        ]),
        ("VULN SCANNER", [
            "Checks HTTP security headers (CSP, HSTS, X-Frame).",
            "Detects exposed backups, git, admin, API docs.",
            "200 = exposed; 403 = exists but forbidden.",
            "CORS wildcard and open-redirect checks.",
        ]),
        ("PASSWORD AUDIT", [
            "Wordlist hash cracking (MD5, SHA1, SHA256, SHA512).",
            "Password strength analyser with scoring.",
            "Default credential list for common services.",
            "No active brute-force — dictionary matching only.",
        ]),
        ("LEGAL NOTICE", [
            "Unauthorized use against systems you do not own",
            "or do not have written permission to test is",
            "illegal and unethical. Always get written consent.",
        ]),
    ]
    for title, lines in sections:
        _box_line("  ┌─ " + title, C.CYAN, C.YELLOW)
        for line in lines:
            _box_line("  │  " + line, C.CYAN, C.WHITE)
        _box_line("", C.CYAN, C.WHITE)
    print(color("╚" + "═" * HELP_INNER + "╝", C.CYAN))
    print()



# ─── HELPERS ─────────────────────────────────────────────────
def clear():
    os.system("cls" if os.name == "nt" else "clear")



def pause():
    input(color("\n  [↩] Press Enter to return to main menu...", C.YELLOW))



def print_header(title):
    print()
    print(color("─" * 62, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))



def section(title):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))



def row(key, val, width=22, val_color=None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))



def err(msg: str):
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))



def ok(msg: str):
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))
