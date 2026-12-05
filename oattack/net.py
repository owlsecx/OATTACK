from .common import *  # noqa: F401,F403




class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None




def http_get(url, timeout=6, follow=True):
    """Return (body, headers_dict, status_code). headers_dict lowercased keys.

    Set-Cookie values are joined with newlines (not commas) so cookie
    dates do not get split. follow=False does not follow redirects.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (OATTACK/2.0 Security Scanner)"},
        )
        handlers = [urllib.request.HTTPSHandler(context=ctx)]
        if not follow:
            handlers.insert(0, NoRedirect())
        opener = urllib.request.build_opener(*handlers)
        try:
            resp = opener.open(req, timeout=timeout)
            raw_headers = resp.headers
            body = resp.read().decode("utf-8", "ignore")
            code = resp.getcode() or 0
        except urllib.error.HTTPError as e:
            raw_headers = e.headers
            try:
                body = e.read().decode("utf-8", "ignore")
            except Exception:
                body = ""
            code = e.code
        headers = {k.lower(): v for k, v in raw_headers.items()}
        if hasattr(raw_headers, "get_all"):
            cookies = raw_headers.get_all("Set-Cookie") or []
            if cookies:
                headers["set-cookie"] = "\n".join(cookies)
        return body, headers, code
    except Exception:
        return "", {}, 0



def resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""



def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""



def _is_ip(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host))



def port_probe(ip, port, timeout=0.8):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        if result != 0:
            return False, ""
        banner_txt = ""
        try:
            http_ports = {80, 8080, 8000, 8888, 3000, 5000}
            if port in http_ports:
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: a\r\n\r\n")
            sock.settimeout(0.5)
            raw = sock.recv(256)
            banner_txt = raw.decode("latin-1", "ignore").split("\n")[0][:60].strip()
        except Exception:
            pass
        return True, banner_txt
    except Exception:
        return False, ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
