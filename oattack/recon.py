from .common import *  # noqa: F401,F403
from .net import _is_ip, port_probe, resolve, reverse_dns
from .ui import C, color, row, section




# ═══════════════════════════════════════════════════════════════
#   RECON ENGINE
# ═══════════════════════════════════════════════════════════════

class ReconEngine:

    SUBDOMAIN_WORDLIST = [
        "www", "mail", "ftp", "ssh", "vpn", "dev", "staging", "api",
        "admin", "portal", "app", "mobile", "static", "cdn", "assets",
        "blog", "shop", "test", "beta", "login", "auth", "smtp",
        "pop", "imap", "webmail", "ns1", "ns2", "mx", "remote",
        "git", "gitlab", "jenkins", "jira", "confluence", "monitor",
        "status", "docs", "support", "help", "forum", "db", "database",
        "mysql", "redis", "proxy", "firewall", "gateway", "router",
        "backup", "old", "new", "secure", "internal", "corp", "intranet",
        "www2", "m", "web", "cloud", "owa", "autodiscover", "vpn2",
        "sso", "idp", "crm", "erp", "panel", "cpanel", "webdisk",
        "ns3", "mx2", "smtp2", "pop3", "imap2", "office", "exchange",
        "files", "share", "nas", "storage", "img", "images", "media",
        "video", "cdn2", "origin", "edge", "stage", "qa", "uat",
        "preprod", "prod", "demo", "sandbox", "dev2", "api2",
        "graphql", "ws", "socket", "push", "notify", "ci", "cd",
        "grafana", "kibana", "prometheus", "nagios", "zabbix",
        "phpmyadmin", "adminer", "wp", "wordpress", "shop2",
    ]

    def run(self, target):
        result = {
            "target":      target,
            "ip":          "",
            "rdns":        "",
            "open_ports":  [],
            "subdomains":  [],
            "cert_subs":   [],
        }

        section("Resolving Target")
        ip = resolve(target)
        if not ip:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] Cannot resolve: " + target, C.RED))
            return result
        result["ip"]   = ip
        result["rdns"] = reverse_dns(ip)
        row("Target", target)
        row("IP",     ip, val_color=C.CYAN)
        if result["rdns"]:
            row("rDNS", result["rdns"])

        section("Port Scan — Top Ports")
        print("  " + color("│", C.YELLOW) + "  " +
              color("PORT".ljust(8), C.DIM) +
              color("SERVICE".ljust(14), C.DIM) +
              color("BANNER", C.DIM))
        print(color("  " + "─" * 62, C.DIM))

        ports_to_scan = sorted(COMMON_PORTS.keys())
        found_ports = []
        with ThreadPoolExecutor(max_workers=32) as pool:
            futs = {pool.submit(port_probe, ip, p): p for p in ports_to_scan}
            for fut in as_completed(futs):
                port = futs[fut]
                try:
                    open_flag, banner_txt = fut.result()
                except Exception:
                    open_flag, banner_txt = False, ""
                if open_flag:
                    found_ports.append((port, banner_txt))

        for port, banner_txt in sorted(found_ports):
            svc   = COMMON_PORTS.get(port, "unknown")
            alert = port in HIGH_RISK_PORTS
            clr   = C.RED if alert else C.GREEN
            tag   = color(" [!]", C.RED + C.BOLD) if alert else ""
            result["open_ports"].append({
                "port":    port,
                "service": svc,
                "banner":  banner_txt,
                "alert":   alert,
            })
            print("  " + color("│", C.YELLOW) + "  " +
                  color(str(port).ljust(8), clr) +
                  color(svc.ljust(14), C.CYAN) +
                  color(banner_txt[:35], C.DIM) +
                  tag)

        if not result["open_ports"]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No common ports open.", C.YELLOW))

        section("Subdomain Enumeration")
        if _is_ip(target):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[i] Target is an IP — skipping subdomain brute-force.", C.DIM))
        else:
            found_subs = []

            def _res(sub):
                fqdn = sub + "." + target
                return fqdn, resolve(fqdn)

            with ThreadPoolExecutor(max_workers=32) as pool:
                futs = [pool.submit(_res, s) for s in self.SUBDOMAIN_WORDLIST]
                for fut in as_completed(futs):
                    fqdn, ip2 = fut.result()
                    if ip2:
                        found_subs.append({"sub": fqdn, "ip": ip2})

            found_subs.sort(key=lambda x: x["sub"])
            result["subdomains"] = found_subs
            for item in found_subs:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("→ ", C.GREEN) +
                      color(item["sub"].ljust(40), C.WHITE) +
                      color(item["ip"], C.CYAN))
            if not found_subs:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[!] No subdomains resolved.", C.DIM))

        if not _is_ip(target):
            section("Certificate Transparency (crt.sh)")
            cert_subs = self._crtsh(target)
            result["cert_subs"] = cert_subs
            if cert_subs:
                for d in cert_subs[:15]:
                    print("  " + color("│", C.YELLOW) + "  " +
                          color("→ ", C.DIM) + color(d, C.WHITE))
                if len(cert_subs) > 15:
                    print("  " + color("│", C.YELLOW) + "  " +
                          color("  ... " + str(len(cert_subs) - 15) + " more", C.DIM))
            else:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("[!] No results from crt.sh.", C.DIM))

        return result

    def _crtsh(self, domain):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            url  = "https://crt.sh/?q=%25." + domain + "&output=json"
            req  = urllib.request.Request(
                url, headers={"User-Agent": "OATTACK/2.0"}
            )
            resp = urllib.request.urlopen(req, timeout=12, context=ctx)
            data = json.loads(resp.read().decode("utf-8", "ignore"))
            domains = set()
            for entry in data:
                name = entry.get("name_value", "")
                for d in name.splitlines():
                    d = d.strip().lstrip("*.")
                    if d.endswith("." + domain) or d == domain:
                        domains.add(d)
            return sorted(domains)
        except Exception:
            return []
