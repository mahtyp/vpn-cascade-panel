"""Локальный поиск сети по IPtoASN. В интернет уходит только запрос общего справочника."""
import gzip
import ipaddress
import mmap
import os
from pathlib import Path
import tempfile
import threading
import time
import urllib.request

URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
CACHE = Path(__file__).with_name("tools") / "ip2asn-combined.tsv"
MAX_AGE = 7 * 86400
_lock = threading.Lock()
_retry_after = 0


def lookup(data, ip):
    """Двоичный поиск по отсортированным диапазонам IPv4, затем IPv6. Границы в байтах."""
    key = (ip.version, int(ip))
    lo, hi = 0, len(data)
    while lo < hi:
        mid = (lo + hi) // 2
        start = data.rfind(b"\n", 0, mid) + 1
        end = data.find(b"\n", mid)
        if end < 0:
            end = len(data)
        first, last, asn, country, name = data[start:end].decode("utf-8", "replace").split("\t", 4)
        lower, upper = ipaddress.ip_address(first), ipaddress.ip_address(last)
        if key < (lower.version, int(lower)):
            hi = start
        elif key > (upper.version, int(upper)):
            lo = end + 1
        else:
            if not 0 < int(asn) <= 4294967295:
                return {}
            result = dict(asn=int(asn), provider=name.strip()[:160])
            if len(country) == 2 and country.isascii() and country.isalpha() and country != "ZZ":
                result["country"] = country.upper()
            return result
    return {}


def download():
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + 25
    with tempfile.NamedTemporaryFile(dir=CACHE.parent, delete=False) as tmp:
        path = Path(tmp.name)
    try:
        req = urllib.request.Request(URL, headers={"User-Agent": "VPN-Dash/1.0"})
        with urllib.request.urlopen(req, timeout=12) as response, \
                gzip.GzipFile(fileobj=response) as gz, path.open("wb") as out:
            while chunk := gz.read(256 * 1024):
                if time.monotonic() > deadline or out.tell() + len(chunk) > 160 * 1024 * 1024:
                    raise ValueError("IPtoASN limit")
                out.write(chunk)
        # Проверяем обе части выгрузки до замены рабочего справочника.
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            for addr in ("1.1.1.1", "2606:4700:4700::1111"):
                if not lookup(data, ipaddress.ip_address(addr)):
                    raise ValueError("IPtoASN format")
        os.replace(path, CACHE)
    finally:
        path.unlink(missing_ok=True)


def describe(entries):
    global _retry_after
    rows, public = [], []
    for item in entries[:500]:
        ip = ipaddress.ip_address(item["ip"])
        row = dict(ip=str(ip), last=item.get("last"))
        rows.append(row)
        if ip.is_global and not ip.is_multicast and not ip.is_reserved:
            public.append((ip, row))
        else:
            row["special"] = True
    if not public:
        return rows, "local"
    with _lock:
        try:
            stale = not CACHE.is_file() or time.time() - CACHE.stat().st_mtime >= MAX_AGE
            if stale and time.monotonic() >= _retry_after:
                try:
                    download()
                    stale = False
                except Exception:
                    # Сеть и формат стороннего справочника не должны мешать просмотру IP.
                    _retry_after = time.monotonic() + 300
            with CACHE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
                for ip, row in public:
                    row.update(lookup(data, ip))
            return rows, "stale" if stale else "ok"
        except (OSError, ValueError):
            return rows, "unavailable"
