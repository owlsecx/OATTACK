#!/usr/bin/env python3
# ============================================================
#              OATTACK - Pentest Toolkit
#    Recon | Vuln Scan | Password Audit | Web Fingerprint
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 2.0
#
#   For authorized security testing only.
# ============================================================

from __future__ import annotations

import os
import sys
import re
import json
import socket
import ssl
import hashlib
import datetime
import argparse
import urllib.request
import urllib.error
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed



# ─── DISCLAIMER ──────────────────────────────────────────────
HELP_INNER = 60



COMMON_PORTS = {
    21:    "FTP",       22:    "SSH",      23:    "Telnet",
    25:    "SMTP",      53:    "DNS",      80:    "HTTP",
    110:   "POP3",      143:   "IMAP",     443:   "HTTPS",
    445:   "SMB",       3306:  "MySQL",    3389:  "RDP",
    5432:  "PostgreSQL",5900:  "VNC",      6379:  "Redis",
    8080:  "HTTP-Alt",  8443:  "HTTPS-Alt",27017: "MongoDB",
    1433:  "MSSQL",     1521:  "Oracle",   11211: "Memcached",
    9200:  "Elasticsearch",    2181: "Zookeeper",
    6443:  "K8s API",   9090:  "Prometheus",4444: "Metasploit",
    3000:  "Node/Dev",  5000:  "Dev HTTP", 8000:  "HTTP-Alt",
    8888:  "HTTP-Alt",  9443:  "HTTPS-Alt",
}



HIGH_RISK_PORTS = {23, 4444, 5900, 6379, 27017, 11211, 9200, 1433, 1521}




# ═══════════════════════════════════════════════════════════════
#   SESSION
# ═══════════════════════════════════════════════════════════════

_session       = []

__all__ = ['COMMON_PORTS', 'HELP_INNER', 'HIGH_RISK_PORTS', 'ThreadPoolExecutor', '_session', 'annotations', 'argparse', 'as_completed', 'datetime', 'hashlib', 'json', 'os', 're', 'socket', 'ssl', 'subprocess', 'sys', 'urllib']

