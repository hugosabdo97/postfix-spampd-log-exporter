#!/usr/bin/env python3
"""Small stdlib-only Prometheus exporter for Mail-in-a-Box mail.log."""
import collections
import datetime
import http.server
import ipaddress
import os
import re
import threading
import time

LOG = os.environ.get("MAIL_LOG", "/var/log/mail.log")
# Bind to loopback by default. On a mesh/private network set MAIL_EXPORTER_BIND to
# the private address Prometheus scrapes from. Never bind 0.0.0.0 on a public MX.
BIND = os.environ.get("MAIL_EXPORTER_BIND", "127.0.0.1")
PORT = int(os.environ.get("MAIL_EXPORTER_PORT", "9614"))
MAX_CLIENTS = int(os.environ.get("MAIL_EXPORTER_MAX_CLIENTS", "2000"))
BUCKETS = (0, 2, 5, 10, 15, 20, float("inf"))

CONNECT = re.compile(r"connect from (.*?)\[([0-9a-fA-F:.]+)\]")
REJECT = re.compile(r"NOQUEUE: reject: (?:(CONNECT|HELO|MAIL|RCPT|DATA) )?from (.*?)\[([0-9a-fA-F:.]+)\]", re.I)
SPAMPD = re.compile(r"spampd\[\d+\]: (identified spam|clean message).*?\(([+-]?[0-9]+(?:\.[0-9]+)?)/([0-9]+(?:\.[0-9]+)?)\)")
AUTH_FAIL = re.compile(r"SASL .*?authentication failed", re.I)
AUTH_OK = re.compile(r"SASL .*?authentication succeeded", re.I)
DELIVERY = re.compile(r"status=(sent|deferred|bounced)\b", re.I)

lock = threading.RLock()
client_counts = collections.OrderedDict()
reject_counts = collections.Counter()
auth_counts = collections.Counter()
delivery_counts = collections.Counter()
spampd_counts = collections.Counter()
score_buckets = collections.Counter()
score_sum = 0.0
score_count = 0
line_counts = collections.Counter()
parse_errors = collections.Counter()


def normalized_reason(text):
    low = text.lower()
    if "blocked using" in low or "rbl" in low or "spamhaus" in low:
        return "rbl"
    if "relay access denied" in low:
        return "relay_denied"
    if "greylisted" in low:
        return "greylisted"
    if "recipient address rejected" in low or "user unknown" in low:
        return "recipient_rejected"
    if "authentication" in low or "sasl" in low:
        return "authentication"
    return "other"


def valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def add_client(ip, hostname, outcome):
    key = (ip, "" if hostname == "unknown" else hostname, outcome)
    if key not in client_counts:
        if len(client_counts) >= MAX_CLIENTS:
            oldest = next(iter(client_counts))
            del client_counts[oldest]
        client_counts[key] = 0
    client_counts[key] += 1


def parse_line(line):
    global score_sum, score_count
    source = "postfix" if "postfix/" in line else ("spampd" if "spampd[" in line else None)
    if source:
        line_counts[source] += 1

    m = CONNECT.search(line) if source == "postfix" and "postfix/smtpd[" in line else None
    if m:
        ip = valid_ip(m.group(2))
        if ip:
            add_client(ip, m.group(1).strip(), "connect")

    m = REJECT.search(line) if source == "postfix" and "postfix/smtpd[" in line else None
    if m:
        ip = valid_ip(m.group(3))
        if ip:
            stage = (m.group(1) or "unknown").lower()
            add_client(ip, m.group(2).strip(), "reject")
            reject_counts[(stage, normalized_reason(line))] += 1
            if "blocked using" in line.lower():
                add_client(ip, m.group(2).strip(), "blocked")

    if source == "postfix" and "postfix/smtpd[" in line:
        if AUTH_FAIL.search(line):
            auth_counts["fail"] += 1
        elif AUTH_OK.search(line):
            auth_counts["ok"] += 1

    m = DELIVERY.search(line) if source == "postfix" else None
    if m:
        delivery_counts[m.group(1).lower()] += 1

    m = SPAMPD.search(line) if source == "spampd" else None
    if m:
        result = "spam" if m.group(1) == "identified spam" else "ham"
        score = float(m.group(2))
        spampd_counts[result] += 1
        score_sum += score
        score_count += 1
        for bound in BUCKETS:
            if score <= bound:
                score_buckets[bound] += 1
    elif source == "spampd" and ("identified spam" in line or "clean message" in line):
        parse_errors["spampd"] += 1


def scrape_file():
    """Initial bounded read, then process appended lines; recover after rotation/truncation."""
    try:
        with open(LOG, "r", encoding="utf-8", errors="replace") as f:
            st = os.fstat(f.fileno())
            identity = (st.st_dev, st.st_ino)
            # First load: read the current active log, bounded by MAX_BOOT_BYTES.
            if not hasattr(scrape_file, "identity"):
                f.seek(max(0, st.st_size - 16 * 1024 * 1024))
                if f.tell():
                    f.readline()
                for line in f:
                    parse_line(line)
                scrape_file.identity = identity
                scrape_file.offset = st.st_size
                return
            if identity != scrape_file.identity or st.st_size < scrape_file.offset:
                # Rotation/truncation: scan the new active file once to restore current counters.
                f.seek(max(0, st.st_size - 16 * 1024 * 1024))
                if f.tell():
                    f.readline()
                for line in f:
                    parse_line(line)
                scrape_file.identity = identity
                scrape_file.offset = st.st_size
                return
            f.seek(scrape_file.offset)
            for line in f:
                parse_line(line)
            scrape_file.offset = f.tell()
    except OSError:
        parse_errors["postfix"] += 1


def esc(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def metric(name, help_text, kind, rows, label_names):
    out = [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"]
    for labels, value in rows:
        label_text = "" if not label_names else "{" + ",".join(f'{k}="{esc(v)}"' for k, v in zip(label_names, labels)) + "}"
        out.append(f"{name}{label_text} {value}")
    return out


def render():
    with lock:
        out = []
        out += metric("postfix_smtpd_client_events_total", "SMTP client events parsed from Postfix logs.", "counter",
                      [(k, v) for k, v in client_counts.items()], ("ip", "host", "outcome"))
        out += metric("postfix_smtpd_reject_reasons_total", "SMTP rejects by stage and normalized reason.", "counter",
                      [(k, v) for k, v in reject_counts.items()], ("stage", "reason"))
        out += metric("postfix_smtpd_auth_total", "SMTP SASL authentication outcomes.", "counter",
                      [((k,), v) for k, v in auth_counts.items()], ("result",))
        out += metric("postfix_delivery_total", "Postfix delivery outcomes.", "counter",
                      [((k,), v) for k, v in delivery_counts.items()], ("status",))
        out += metric("spampd_message_total", "Messages processed by spampd by verdict.", "counter",
                      [((k,), v) for k, v in spampd_counts.items()], ("result",))
        out += ["# HELP spampd_score SpamAssassin score of processed messages.", "# TYPE spampd_score histogram"]
        for bound in BUCKETS:
            le = "+Inf" if bound == float("inf") else str(bound)
            out.append(f'spampd_score_bucket{{le="{le}"}} {score_buckets[bound]}')
        out += [f"spampd_score_sum {score_sum:.6f}", f"spampd_score_count {score_count}"]
        out += metric("mail_exporter_lines_total", "Log lines read by source.", "counter",
                      [((k,), v) for k, v in line_counts.items()], ("source",))
        out += metric("mail_exporter_parse_errors_total", "Log parsing or input errors by source.", "counter",
                      [((k,), v) for k, v in parse_errors.items()], ("source",))
        out.append("mail_exporter_up 1")
        return "\n".join(out) + "\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/metrics", "/"):
            self.send_error(404)
            return
        scrape_file()
        body = render().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    # Prime from the active log before accepting scrapes.
    scrape_file()
    print(f"mail exporter listening on {BIND}:{PORT}, log={LOG}", flush=True)
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
