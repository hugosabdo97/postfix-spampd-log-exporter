# Postfix + spampd Prometheus Exporter

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg?style=flat-square)](https://www.python.org/)
[![Prometheus](https://img.shields.io/badge/Prometheus-ready-orange.svg?style=flat-square)](https://prometheus.io/)
[![Grafana](https://img.shields.io/badge/Grafana-25%20panels-F46800.svg?style=flat-square)](https://grafana.com/)

A **stdlib-only** Prometheus exporter that turns a Postfix + spampd `mail.log` into
per-IP SMTP observability: who connected, who got rejected and why, which clients
were blocked by DNSBL, and what SpamAssassin scored each message.

The key design point: **no message-id correlation is required.** Postfix already
prints the client IP *and* the verdict on the same line, so a single regex pass over
the log is enough.

![Pipeline flow](assets/mail-flow.png)

## Why this exists

Standard Postfix exporters give you queue depth and per-message counters, but not
"which IP kept hammering my MX at 03:00, and was it RBL-blocked or just relaying
without auth?" spampd writes scores as a *separate* log stream that has no IP in it,
so the two never join by message-id in practice. Treating them as two independent
streams — one IP-labelled, one not — answers the operational question with a
fraction of the complexity.

## Components

| File | Purpose |
| :--- | :--- |
| `templates/mail_exporter.py` | The exporter. Pure stdlib (`http.server` + `re`), no `prometheus_client` needed. |
| `templates/mail-exporter.service` | systemd unit to keep it running. |
| `templates/mail_security_alerts.yml` | 3 Prometheus alert rules (exporter down, spam volume, reject storm). |
| `templates/mail_dashboard.json` | 25-panel Grafana dashboard (20 panels + 5 row dividers). |
| `assets/mail-flow.png` | Architecture flow diagram. |

---

## Exposed metrics

### SMTP client activity
| Metric | Type | Labels | Source log line |
| :--- | :--- | :--- | :--- |
| `postfix_smtpd_client_events_total` | counter | `ip`, `host`, `outcome` | `connect from` / `NOQUEUE: reject` |

`outcome` is one of:

- `connect` — the client opened a session
- `reject` — Postfix rejected at some stage
- `blocked` — the reject was a DNSBL/RBL hit (emitted **in addition to** `reject`,
  so `sum(outcome="reject")` still counts it once)

`host` carries the PTR name when Postfix resolved one, and is `""` for `unknown[...]`
clients. Undefined clients are the interesting ones, so dropping the literal string
"unknown" keeps the label set clean.

### Rejects by reason
| Metric | Type | Labels |
| :--- | :--- | :--- |
| `postfix_smtpd_reject_reasons_total` | counter | `stage`, `reason` |

`stage` ∈ `connect`, `helo`, `mail`, `rcpt`, `data`, `unknown`.
`reason` is a **closed set** so series count stays bounded:

| `reason` | Matched from |
| :--- | :--- |
| `rbl` | `blocked using`, `spamhaus`, `rbl` |
| `relay_denied` | `Relay access denied` |
| `greylisted` | `Greylisted` |
| `recipient_rejected` | `Recipient address rejected`, `user unknown` |
| `authentication` | `SASL`, `authentication` |
| `other` | anything else |

### Spam analysis (spampd / SpamAssassin)
| Metric | Type | Labels |
| :--- | :--- | :--- |
| `spampd_message_total` | counter | `result` (`spam` \| `ham`) |
| `spampd_score` | histogram | — (buckets 0, 2, 5, 10, 15, 20, +Inf) |

These are deliberately **IP-free**. A message's spam score is not a property of the
sending IP, and labelling scores by IP would multiply cardinality for no analytical
gain.

### Auth, delivery and self-instrumentation
| Metric | Type | Labels |
| :--- | :--- | :--- |
| `postfix_smtpd_auth_total` | counter | `result` (`ok` \| `fail`) |
| `postfix_delivery_total` | counter | `status` (`sent` \| `deferred` \| `bounced`) |
| `mail_exporter_lines_total` | counter | `source` (`postfix` \| `spampd`) |
| `mail_exporter_parse_errors_total` | counter | `source` |
| `mail_exporter_up` | gauge | — (always `1` while serving) |

`mail_exporter_parse_errors_total` is the canary: if spampd changes its log format,
this counter climbs before your dashboards silently go flat.

---

## Deployment

### 1. Install the exporter

```bash
# On the mail host (as root)
mkdir -p /opt/mail-exporter
install -m 0755 templates/mail_exporter.py /opt/mail-exporter/mail_exporter.py
python3 -m py_compile /opt/mail-exporter/mail_exporter.py   # sanity check
```

Configuration is via environment variables, so no file editing is needed:

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `MAIL_LOG` | `/var/log/mail.log` | Log file to tail |
| `MAIL_EXPORTER_BIND` | `127.0.0.1` | **Bind address — set this to the private/mesh IP Prometheus scrapes from** |
| `MAIL_EXPORTER_PORT` | `9614` | Listen port |
| `MAIL_EXPORTER_MAX_CLIENTS` | `2000` | LRU cap on distinct IP series |

> **Do not bind `0.0.0.0` on a public mail server.** That publishes your client
> intelligence to the internet. Set `MAIL_EXPORTER_BIND` to a loopback or mesh/private
> address and verify with `ss -tulpn | grep 9614` — you want `127.0.0.1:9614` or your
> WireGuard/NetBird address, never `0.0.0.0:9614`.

### 2. Run it as a service

```bash
install -m 0644 templates/mail-exporter.service /etc/systemd/system/mail-exporter.service
systemctl daemon-reload
systemctl enable --now mail-exporter
systemctl status mail-exporter --no-pager
curl -s http://127.0.0.1:9614/metrics | head -20
```

If you use a different bind address or port, edit the `Environment=` lines in the unit
(defaults are `127.0.0.1` / `9614`):

```ini
[Service]
Environment=MAIL_EXPORTER_BIND=10.0.0.5
Environment=MAIL_EXPORTER_PORT=9614
```

### 3. Register the scrape target

Append to `/etc/prometheus/prometheus.yml` (via YAML tooling, not a heredoc —
Prometheus config is whitespace-sensitive):

```yaml
  - job_name: 'mail-mx'
    static_configs:
      - targets: ['100.73.22.123:9614']
```

Validate and restart. Note that some packaged Prometheus units have **no reload verb**,
so `systemctl restart prometheus` is the reliable path:

```bash
promtool check config /etc/prometheus/prometheus.yml
systemctl restart prometheus
```

### 4. Load the alert rules

```bash
install -m 0644 templates/mail_security_alerts.yml /etc/prometheus/rules/mail_security_alerts.yml
# then add to rule_files:
#   - /etc/prometheus/rules/mail_security_alerts.yml
promtool check rules /etc/prometheus/rules/mail_security_alerts.yml
systemctl restart prometheus
```

| Alert | Expression | For | Severity |
| :--- | :--- | :--- | :--- |
| `MailServerExporterDown` | `mail_exporter_up == 0` | 3m | critical |
| `HighSpamVolumeWarning` | `rate(spampd_message_total{result="spam"}[10m]) > 0.5` | 5m | warning |
| `MassiveSmtpRejects` | `rate(postfix_smtpd_reject_reasons_total[5m]) > 2` | 5m | warning |

### 5. Import the dashboard

In Grafana: **Dashboards → New → Import → Upload JSON**, or via API:

```bash
curl -u admin:admin -X POST -H 'Content-Type: application/json' \
  -d "{\"dashboard\": $(cat templates/mail_dashboard.json), \"overwrite\": true}" \
  http://localhost:3000/api/dashboards/db
```

The JSON declares a `${DS_PROMETHEUS}` input, so Grafana prompts you to pick the
datasource during import — no UID editing required.

---

## Dashboard layout

| Section | Panels |
| :--- | :--- |
| **Overview (24h)** | Exporter up/down, SMTP connections, rejects, reject ratio %, RBL blocked, avg spam score |
| **SMTP Traffic & Rejects** | Events by outcome over time, reject reasons over time, reject reason share (donut) |
| **Threat Hunting** | Top rejected IPs (table), rejected volume by IP (bar gauge), top connecting IPs (table) |
| **Spam Analysis** | Spam vs ham rate, average score vs the 5.0 threshold, score distribution heatmap |
| **Delivery & Footprint** | Delivery outcomes, sent/bounced totals, unique client IP count, RBL-blocked clients table |

---

## Operational notes

### Log rotation is handled
The exporter tracks `(st_dev, st_ino)` plus a byte offset. When logrotate swaps the
file — new inode, or size smaller than the last offset — it re-scans the tail once so
counters don't silently freeze.

### Memory is bounded
Distinct `(ip, host, outcome)` combinations are capped at `MAIL_EXPORTER_MAX_CLIENTS`
(default 2000) with LRU eviction. A botnet cycling through thousands of source
addresses cannot grow the process without limit. Measured steady state on a live MX
with ~12.5k connections/day: **~10 MB RSS**.

### IPv6 is supported
SMTP increasingly arrives over IPv6, and IPv6 clients are often exactly the ones you
want to see. The regex accepts `[0-9a-fA-F:.]+` and every candidate is validated with
`ipaddress.ip_address()` before being used as a label value.

### Counters reset on restart
All metrics are in-process counters. After a restart, `rate()` will show a reset dip
and absolute totals restart from zero. If you need restart-surviving totals, pair this
with `node_exporter`'s textfile collector instead of the HTTP endpoint.

---

## Requirements

- Python 3.8+ (stdlib only — no pip install)
- Postfix logging to a file readable by the exporter's user
- spampd (Postfix Content Filter) writing to the same syslog stream

Works on Debian/Ubuntu (tested on Ubuntu 22.04 with Mail-in-a-Box) and any distro
where Postfix logs through rsyslog to `/var/log/mail.log`.

## License

MIT — see [LICENSE](LICENSE).
