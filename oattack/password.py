from .common import *  # noqa: F401,F403
from .ui import C, color, err, row, section




# ═══════════════════════════════════════════════════════════════
#   PASSWORD AUDITOR
# ═══════════════════════════════════════════════════════════════

class PasswordAuditor:
    """
    Dictionary-based hash cracking and password strength analysis.
    No active brute-force or network authentication.
    """

    ROCKYOU_SAMPLE = [
        "123456","password","123456789","12345678","12345","1234567",
        "1234567890","qwerty","abc123","111111","123123","admin",
        "letmein","welcome","monkey","dragon","master","sunshine",
        "princess","shadow","superman","michael","football","login",
        "pass","test","1q2w3e4r","passw0rd","password1","123qwe",
        "iloveyou","1234","121212","654321","admin123","123321",
        "qwerty123","qazwsx","zxcvbn","987654321","1111111","666666",
        "777777","888888","000000","1111","2222","3333","4444",
        "secret","root","toor","server","network","security",
    ]

    DEFAULT_CREDS = [
        ("admin",     "admin"),      ("admin",    "password"),
        ("admin",     "123456"),     ("admin",    "admin123"),
        ("root",      "root"),       ("root",     "toor"),
        ("root",      "password"),   ("user",     "user"),
        ("test",      "test"),       ("guest",    "guest"),
        ("operator",  "operator"),   ("manager",  "manager"),
        ("sa",        "sa"),         ("sa",       ""),
        ("postgres",  "postgres"),   ("oracle",   "oracle"),
        ("mysql",     "mysql"),      ("redis",    ""),
        ("mongo",     "mongo"),      ("elastic",  "elastic"),
        ("ubuntu",    "ubuntu"),     ("pi",       "raspberry"),
        ("cisco",     "cisco"),      ("ubnt",     "ubnt"),
        ("admin",     "1234"),       ("admin",    "12345"),
    ]

    CHAR_SETS = {
        "lowercase": set("abcdefghijklmnopqrstuvwxyz"),
        "uppercase": set("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        "digits":    set("0123456789"),
        "symbols":   set("!@#$%^&*()_+-=[]{}|;:,.<>?/~`"),
    }

    def crack_hash(self, hash_val, wordlist_path=None):
        hash_val  = hash_val.strip().lower()
        hash_len  = len(hash_val)
        algo_map  = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
        algo      = algo_map.get(hash_len, "")

        result = {
            "hash":        hash_val,
            "algorithm":   algo,
            "cracked":     False,
            "plaintext":   "",
            "source":      "",
            "tried":       0,
        }

        if not algo:
            result["error"] = "Unknown hash length — supported: MD5, SHA1, SHA256, SHA512"
            err(result["error"])
            return result

        section("Hash Cracking — " + algo.upper())
        row("Hash",      hash_val[:40] + ("..." if len(hash_val) > 40 else ""))
        row("Algorithm", algo.upper())

        def try_word(word):
            h = hashlib.new(algo)
            h.update(word.encode("utf-8", "ignore"))
            return h.hexdigest() == hash_val

        print("  " + color("│", C.YELLOW) + "  " +
              color("[*] Trying built-in sample wordlist...", C.DIM))
        for word in self.ROCKYOU_SAMPLE:
            result["tried"] += 1
            if try_word(word):
                result["cracked"]   = True
                result["plaintext"] = word
                result["source"]    = "built-in sample"
                break

        if not result["cracked"] and wordlist_path and os.path.exists(wordlist_path):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[*] Trying wordlist: " + wordlist_path, C.DIM))
            try:
                with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        word = line.strip()
                        if not word:
                            continue
                        result["tried"] += 1
                        if try_word(word):
                            result["cracked"]   = True
                            result["plaintext"] = word
                            result["source"]    = wordlist_path
                            break
                        if result["tried"] > 5000000:
                            break
            except Exception as e:
                err("Cannot read wordlist: " + str(e)[:50])

        section("Result")
        row("Tried", str(result["tried"]) + " passwords")
        if result["cracked"]:
            row("Status",    "CRACKED", val_color=C.RED + C.BOLD)
            row("Plaintext", result["plaintext"], val_color=C.RED + C.BOLD)
            row("Source",    result["source"])
        else:
            row("Status", "Not cracked", val_color=C.GREEN)

        return result

    def strength_check(self, password):
        score     = 0
        feedback  = []
        checks    = {}

        length = len(password)
        checks["length"] = length

        if length < 6:
            feedback.append("Too short — minimum 12 recommended")
        elif length < 10:
            score += 1
            feedback.append("Short — increase to 12+ characters")
        elif length < 14:
            score += 2
        else:
            score += 3

        has_lower = any(c in self.CHAR_SETS["lowercase"] for c in password)
        has_upper = any(c in self.CHAR_SETS["uppercase"] for c in password)
        has_digit = any(c in self.CHAR_SETS["digits"]    for c in password)
        has_sym   = any(c in self.CHAR_SETS["symbols"]   for c in password)

        checks["lowercase"] = has_lower
        checks["uppercase"] = has_upper
        checks["digits"]    = has_digit
        checks["symbols"]   = has_sym

        sets_used = sum([has_lower, has_upper, has_digit, has_sym])
        score += sets_used

        if not has_upper:   feedback.append("Add uppercase letters")
        if not has_digit:   feedback.append("Add numbers")
        if not has_sym:     feedback.append("Add symbols (!@#$...)")

        if re.search(r'(.)\1{2,}', password):
            score -= 1
            feedback.append("Repeated characters detected")
        if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde'
                     r'|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|'
                     r'opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
            score -= 1
            feedback.append("Sequential characters detected")

        if password.lower() in self.ROCKYOU_SAMPLE:
            score = 0
            feedback.append("Common password — change immediately")

        score = max(0, min(10, score))

        if score <= 2:
            label = "VERY WEAK"
            clr   = C.RED + C.BOLD
        elif score <= 4:
            label = "WEAK"
            clr   = C.RED
        elif score <= 6:
            label = "MODERATE"
            clr   = C.YELLOW
        elif score <= 8:
            label = "STRONG"
            clr   = C.GREEN
        else:
            label = "VERY STRONG"
            clr   = C.GREEN + C.BOLD

        return {
            "password": "*" * len(password),
            "score":    score,
            "label":    label,
            "label_clr":clr,
            "checks":   checks,
            "feedback": feedback,
        }

    def default_creds_list(self, service_filter=""):
        filtered = self.DEFAULT_CREDS
        if service_filter:
            sf = service_filter.lower()
            filtered = [(u, p) for u, p in self.DEFAULT_CREDS
                        if sf in u.lower() or sf in p.lower()]
        return filtered

    def print_strength(self, r):
        section("Password Strength Analysis")
        bar_filled = int(r["score"] * 2)
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        print("  " + color("│", C.YELLOW) + "  " +
              color("Score  : ", C.CYAN) +
              color(bar, r["label_clr"]) + "  " +
              color(str(r["score"]) + "/10", C.WHITE + C.BOLD))
        print("  " + color("│", C.YELLOW) + "  " +
              color("Rating : ", C.CYAN) +
              color(r["label"], r["label_clr"] + C.BOLD))
        print()

        checks = r["checks"]
        items = [
            ("Length",    str(checks["length"]) + " chars",
             C.GREEN if checks["length"] >= 12 else C.RED),
            ("Lowercase", "Yes" if checks["lowercase"] else "No",
             C.GREEN if checks["lowercase"] else C.RED),
            ("Uppercase", "Yes" if checks["uppercase"] else "No",
             C.GREEN if checks["uppercase"] else C.RED),
            ("Digits",    "Yes" if checks["digits"] else "No",
             C.GREEN if checks["digits"]    else C.RED),
            ("Symbols",   "Yes" if checks["symbols"] else "No",
             C.GREEN if checks["symbols"]   else C.RED),
        ]
        for label, val, clr in items:
            row(label, val, val_color=clr)

        if r["feedback"]:
            section("Recommendations")
            for tip in r["feedback"]:
                print("  " + color("│", C.YELLOW) + "  " +
                      color("→ ", C.DIM) + color(tip, C.WHITE))
