from .common import *  # noqa: F401,F403
from .net import http_get
from .ui import C, color, row, section




# ═══════════════════════════════════════════════════════════════
#   WEB FINGERPRINTER
# ═══════════════════════════════════════════════════════════════

class WebFingerprinter:
    """
    Passive technology fingerprinting from HTTP headers,
    HTML content, and meta tags.
    """

    CMS_SIGNATURES = [
        ("WordPress",   ["/wp-content/", "/wp-includes/", "wp-json"]),
        ("Joomla",      ["/components/com_", "Joomla!", "/media/jui/"]),
        ("Drupal",      ["Drupal.settings", "/sites/default/files/", "X-Generator: Drupal"]),
        ("Magento",     ["Mage.Cookies", "/skin/frontend/"]),
        ("Shopify",     ["cdn.shopify.com", "Shopify.theme", "/shopify/"]),
        ("WooCommerce", ["woocommerce", "wc-ajax", "/wc-api/"]),
        ("Laravel",     ["laravel_session", "XSRF-TOKEN", "/vendor/laravel/"]),
        ("Django",      ["csrfmiddlewaretoken", "djdt", "__admin_media_prefix__"]),
        ("Flask",       ["Werkzeug", "Python/Werkzeug"]),
        ("Express.js",  ["X-Powered-By: Express", "connect.sid"]),
        ("ASP.NET",     ["__VIEWSTATE", "ASP.NET_SessionId", "X-AspNet-Version"]),
        ("Spring",      ["org.springframework"]),
        ("Ruby Rails",  ["_rails_session", "X-Runtime", "rack.session"]),
        ("Next.js",     ["__NEXT_DATA__", "_next/static/", "next/dist"]),
        ("React",       ["__reactFiber", "react-dom", "_reactRootContainer"]),
        ("Angular",     ["ng-version", "ng-app", "angular.min.js"]),
        ("Vue.js",      ["__vue__", "vue.min.js", "Vue.config"]),
    ]

    WAF_SIGNATURES = [
        ("Cloudflare",       ["cf-ray", "cf-cache-status", "__cfduid", "cloudflare"]),
        ("AWS WAF",          ["x-amzn-requestid", "x-amz-cf-id", "awselb"]),
        ("Akamai",           ["akamai-request-id", "x-akamai-transformed", "ak_bmsc"]),
        ("Incapsula",        ["incap_ses", "visid_incap", "X-CDN: Incapsula"]),
        ("Sucuri",           ["x-sucuri-id", "sucuri-clientside"]),
        ("F5 BIG-IP",        ["bigipserver", "BIGipServer", "TS01"]),
        ("ModSecurity",      ["mod_security", "NOYB"]),
        ("Nginx WAF",        ["x-nf-request-id", "x-ratelimit-limit"]),
    ]

    SERVER_TECH = [
        ("nginx",     "nginx"),
        ("Apache",    "apache"),
        ("IIS",       "microsoft-iis"),
        ("LiteSpeed", "litespeed"),
        ("Caddy",     "caddy"),
        ("Gunicorn",  "gunicorn"),
        ("Tomcat",    "tomcat"),
        ("Node.js",   "node.js"),
    ]

    def fingerprint(self, target):
        result = {
            "target":       target,
            "url":          "",
            "status":       0,
            "cms":          [],
            "waf":          [],
            "server":       "",
            "technologies": [],
            "cookies":      [],
            "interesting":  [],
        }

        base = target if target.startswith("http") else "https://" + target
        result["url"] = base

        section("Fetching Target")
        body, headers, code = http_get(base, timeout=8)
        result["status"] = code

        if code == 0:
            host = target.replace("https://", "").replace("http://", "")
            base = "http://" + host
            body, headers, code = http_get(base, timeout=8)
            result["status"] = code
            result["url"] = base

        if code == 0:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] Target unreachable.", C.RED))
            return result

        row("Status", str(code),
            val_color=C.GREEN if code < 400 else C.RED)

        headers_lower = headers
        body_lower    = body.lower()
        all_text      = body_lower + " " + " ".join(headers_lower.values()).lower()

        section("Server Technology")
        server_val = headers_lower.get("server", "")
        powered_by = headers_lower.get("x-powered-by", "")
        if server_val:
            result["server"] = server_val
            for name, sig in self.SERVER_TECH:
                if sig.lower() in server_val.lower():
                    result["technologies"].append(name)
            row("Server",     server_val[:55])
        if powered_by:
            row("X-Powered-By", powered_by[:55], val_color=C.YELLOW)
            result["technologies"].append(powered_by[:30])
        if not server_val and not powered_by:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] Server header hidden — good practice.", C.GREEN))

        section("CMS / Framework Detection")
        detected_cms = []
        for cms_name, sigs in self.CMS_SIGNATURES:
            for sig in sigs:
                if sig.lower() in all_text:
                    if cms_name not in detected_cms:
                        detected_cms.append(cms_name)
                    break
        result["cms"] = detected_cms
        if detected_cms:
            for cms in detected_cms:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("→ ", C.CYAN) + color(cms, C.WHITE + C.BOLD))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No CMS/framework fingerprint found.", C.DIM))

        section("WAF / CDN Detection")
        detected_waf = []
        hdr_blob = str(headers_lower).lower()
        for waf_name, sigs in self.WAF_SIGNATURES:
            for sig in sigs:
                if sig.lower() in all_text or sig.lower() in hdr_blob:
                    if waf_name not in detected_waf:
                        detected_waf.append(waf_name)
                    break
        result["waf"] = detected_waf
        if detected_waf:
            for waf in detected_waf:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("→ ", C.GREEN) + color(waf, C.WHITE))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No WAF/CDN detected.", C.DIM))

        section("Cookies Analysis")
        cookie_header = headers_lower.get("set-cookie", "")
        if cookie_header:
            cookies = [c.strip() for c in cookie_header.split("\n") if c.strip()]
            result["cookies"] = cookies[:10]
            for ck in cookies[:6]:
                low          = ck.lower()
                has_secure   = "secure"   in low
                has_httponly = "httponly" in low
                has_samesite = "samesite" in low
                name         = ck.split("=")[0][:30]
                flags  = []
                issues = []
                if has_secure:   flags.append(color("Secure", C.GREEN))
                else:            issues.append("missing Secure flag")
                if has_httponly: flags.append(color("HttpOnly", C.GREEN))
                else:            issues.append("missing HttpOnly flag")
                if has_samesite: flags.append(color("SameSite", C.GREEN))
                flags_str  = " ".join(flags) if flags else ""
                issues_str = ", ".join(issues)
                clr_name   = C.RED if issues else C.WHITE
                print("  " + color("│", C.YELLOW) + "  " +
                      color(name.ljust(22), clr_name) +
                      flags_str +
                      (color("  [" + issues_str + "]", C.YELLOW) if issues else ""))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[i] No Set-Cookie headers.", C.DIM))

        section("Interesting Headers")
        interesting_keys = [
            "content-security-policy", "x-frame-options",
            "strict-transport-security", "x-generator",
            "x-readme", "x-request-id", "x-correlation-id",
            "access-control-allow-origin",
        ]
        found_any = False
        for k in interesting_keys:
            val = headers_lower.get(k, "")
            if val:
                found_any = True
                result["interesting"].append({k: val[:80]})
                print("  " + color("│", C.YELLOW) + "  " +
                      color(k.ljust(34), C.CYAN) +
                      color(val[:35], C.WHITE))
        if not found_any:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[i] No notable headers.", C.DIM))

        return result
