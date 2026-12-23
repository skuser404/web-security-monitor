"""Checks HTTPS certificate expiry and security headers for each site in sites.txt."""
import socket
import ssl
import time
import urllib.error
import urllib.request

WARN_DAYS = 14  # flag certificates that expire within this many days

HEADERS = {
    "HSTS": "Strict-Transport-Security",
    "CSP": "Content-Security-Policy",
    "X-Frame": "X-Frame-Options",
    "No-Sniff": "X-Content-Type-Options",
    "Referrer": "Referrer-Policy",
}


def cert_status(days):
    """Return the days left, with a warning sign if the certificate expires soon."""
    return f"⚠️ {days}" if days <= WARN_DAYS else str(days)


def cert_days_left(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=15) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    return int((expires - time.time()) // 86400)


def get_headers(host):
    req = urllib.request.Request(
        f"https://{host}", headers={"User-Agent": "web-security-monitor"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return res.headers
    except urllib.error.HTTPError as err:
        return err.headers


def check(host):
    try:
        days = cert_status(cert_days_left(host))
    except (OSError, ValueError) as err:
        days = f"Error: {type(err).__name__}"
    try:
        found = get_headers(host)
        marks = ["✅" if found.get(h) else "❌" for h in HEADERS.values()]
        score = f"{marks.count('✅')}/{len(marks)}"
    except (OSError, ValueError):
        marks, score = ["-"] * len(HEADERS), "Unreachable"
    return f"| {host} | {days} | {' | '.join(marks)} | {score} |"


def main():
    with open("sites.txt", encoding="utf-8") as f:
        sites = [s.strip() for s in f if s.strip() and not s.startswith("#")]
    lines = [
        "# Web Security Report",
        "",
        f"| Site | Cert days left | {' | '.join(HEADERS)} | Score |",
        "|" + "---|" * (len(HEADERS) + 3),
        *map(check, sites),
    ]
    with open("REPORT.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
