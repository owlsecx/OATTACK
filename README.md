<h1 align="center">🦉 OAttack</h1>

<p align="center"><b>Offensive pentest toolkit</b><br/>
recon, vuln scan, password audit, web fingerprint, SSL/TLS check, in one place.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAttack/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Run only against targets you own or have explicit written authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAttack is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAttack bundles the five things I reach for at the start of nearly every engagement, so I don't have to stitch five tools (and five output formats) together:

---

## ✨ Features

- **Recon** — DNS/reverse-DNS, a quick port sweep over the common and high-risk ports, banner grabbing
- **Vuln scan** — lightweight web checks for the usual low-hanging fruit
- **Password audit** — strength scoring, and an offline hash cracker (MD5/SHA-1/SHA-256) against a wordlist or the built-in sample list
- **Web fingerprint** — server, tech stack and header analysis
- **SSL/TLS check** — certificate and protocol inspection for a hostname

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAttack` from the
[v1.0 release](https://github.com/owlsecx/OAttack/releases/tag/v1.0):

```bash
chmod +x OAttack
./OAttack
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAttack.git
cd OAttack
python3 OAttack --help
```

---

## 🚀 Usage

```bash
python3 OAttack                      # interactive menu
python3 OAttack -r example.com       # recon
python3 OAttack -v https://example.com
python3 OAttack -f https://example.com
python3 OAttack -s example.com       # SSL/TLS
python3 OAttack -r example.com -o report.json
```

Run `./OAttack` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OAttack
oattack/
oattack/__init__.py
oattack/__main__.py
oattack/cli.py
oattack/common.py
oattack/fingerprint.py
oattack/net.py
oattack/password.py
oattack/recon.py
oattack/report.py
oattack/sslcheck.py
oattack/ui.py
oattack/vuln.py
```

---

## 🔍 Transparency

OAttack is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OAttack/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OAttack is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
