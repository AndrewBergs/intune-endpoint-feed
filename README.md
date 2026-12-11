# Intune endpoint feed (Microsoft, Apple, Google)

A GitHub Action rebuilds these lists every day from the vendors' published
network requirements for Microsoft Intune, Apple device management and
Android Enterprise. Network devices can pull them from fixed raw URLs.

Every file is at
`https://raw.githubusercontent.com/AndrewBergs/intune-endpoint-feed/main/output/<path>`.

### Formats

- **`.txt`**: one entry per line, nothing else. Use these for network
  devices: Cisco FMC feeds and WLC URL lists read plain lists only.
- **`endpoints.json`**: everything in one structured file, for scripts and
  automation.
- **`endpoints.csv`**: one row per entry, for spreadsheets.

No list file carries a timestamp, so a file changes only when its entries
change. The run time and per-source status are in `last-run.txt`.

### Plain lists

| Path | Contents |
|---|---|
| `fqdn.txt` | All hostnames, all vendors, wildcards kept (`*.manage.microsoft.com`) |
| `domains.txt` | Same as domains: `*.` removed; a wildcard inside a label (`macsidecar*.manage.microsoft.com`) reduced to the parent (`manage.microsoft.com`). For matchers where `example.com` also covers its subdomains |
| `ip.txt` | Microsoft and Apple CIDRs, IPv4 and IPv6 (Google ranges not included, see `google/ip.txt`) |
| `microsoft/fqdn.txt`, `microsoft/domains.txt`, `microsoft/ip.txt` | Microsoft Intune only (IPs include Azure Front Door) |
| `apple/fqdn.txt`, `apple/domains.txt`, `apple/ip.txt` | Apple only (IPs: `17.0.0.0/8`, `2403:300::/32`, `2620:149::/32`, `2a01:b740::/32`) |
| `google/fqdn.txt`, `google/domains.txt`, `google/ip.txt` | Android Enterprise only. `ip.txt` is `goog.json` minus `cloud.json` (broad, see below) |

### Structured files

`endpoints.json`:

```json
{
  "schema_version": 1,
  "vendors": {
    "microsoft": {
      "source_url": "https://learn.microsoft.com/...",
      "fqdn": ["*.manage.microsoft.com", "..."],
      "domains": ["manage.microsoft.com", "..."],
      "ip": ["13.107.219.0/24", "..."],
      "endpoints": [
        {"host": "*.manage.microsoft.com", "type": "fqdn",
         "ports": ["80", "443"], "protocols": ["TCP"], "source": "microsoft"}
      ]
    },
    "apple": {"...": "same shape"},
    "google": {"...": "same shape, plus ip_note"}
  }
}
```

`ports` and `protocols` are empty where the vendor gives none. `source` is
`custom` for entries from `sources/custom-allow.txt`.

`endpoints.csv`: `source,host,ports,protocol`; ports and protocols are
`;`-separated. Google IP ranges are not in the CSV.

## Sources

| Source | Page | What is taken |
|---|---|---|
| `microsoft` | <https://learn.microsoft.com/en-us/intune/fundamentals/endpoints> | Every `<code>` entry between "Access for managed devices" and "Related content" (tables and the consolidated list), plus Device Health Attestation hosts (`*.attest.azure.net`). All regions. Ports from the tables |
| `apple` | <https://support.apple.com/en-us/101555> | Hosts column of every table, ports and protocol columns; IP ranges from the "Firewalls" section |
| `google` | <https://support.google.com/work/android/answer/10513641> | Hosts column of the **Devices** table. The Consoles table (on-premises EMM consoles) is not included |
| `google-ip` | <https://www.gstatic.com/ipranges/goog.json>, <https://www.gstatic.com/ipranges/cloud.json> | Google-owned ranges minus Google Cloud customer ranges |
| `custom` | `sources/custom-allow.txt` | Manual additions (for example `graph.microsoft.com`, named only in prose). An optional vendor field puts an entry in that vendor's files |

## Safety rules

- A source that fails to fetch or parse, or returns fewer than 70% of its
  previous entry count, keeps its previous entries. The run then exits
  non-zero and the failure email goes out (see below).
- First run minimums: Microsoft 80, Apple 80, Google 25, Google IP 20.
- Over-broad or non-public entries are never published, whatever the source
  says: IPv4 wider than `/8`, IPv6 wider than `/20`, private, reserved or
  other non-global ranges, and wildcards that cover a whole top-level or
  public suffix (`*.com`, `*.co.uk`). A vendor entry like that is dropped and
  the run fails; in `sources/custom-allow.txt` it stops the build.
- Only the vendors' own pages feed the lists. No third-party list is used.
- Google: if the page parse finds fewer than 25 hosts, `sources/google-android.txt`
  (snapshot of the Devices table) is used. Reported as a failure.
- An empty list is never written.
- `last-run.txt` is committed on every run. This keeps the schedule alive:
  GitHub disables scheduled workflows in public repositories after 60 days
  without activity.
- Commit messages list added (`+`) and removed (`-`) entries.

## Failure email

The last workflow step emails a notice when any step fails. Settings are
repository secrets (Settings > Secrets and variables > Actions), so neither
the SMTP password nor the recipient addresses appear in this public repo:

| Secret | Value |
|---|---|
| `SMTP_HOST` | SMTP server, e.g. `smtp.example.com` |
| `SMTP_PORT` | `465` for implicit TLS, `587` (default) for STARTTLS |
| `SMTP_USER`, `SMTP_PASSWORD` | SMTP login (leave unset for a relay without auth) |
| `MAIL_FROM` | Sender address; must be allowed by the SMTP provider's domain (SPF/DMARC) |
| `MAIL_TO` | Recipients, comma-separated |

Test it: Actions > Update endpoint feed > Run workflow > tick
"Also send a test email". Without the secrets the step only logs a warning.
GitHub also emails the account owner about failed scheduled runs.

## Security notes

- These files are allowlists. Anyone who can push to this repository can
  change what the consuming firewalls allow. Keep two-factor authentication
  on the owning account, and limit who has write access.
- Actions are pinned to commit SHAs; the build and email scripts use the
  Python standard library only, so there are no third-party packages.
- Some vendor-required wildcards cover domains where anyone can host content,
  e.g. `*.googleapis.com` (includes `storage.googleapis.com`),
  `*.webpubsub.azure.com`, `*.powershellgallery.com`. Apply the lists to
  managed-device network segments, not as a general internet allowlist.

## Consuming the lists in a Cisco estate

Cisco ISE cannot pull URL feeds. Pick the consumer by what it can enforce:

- **Secure Firewall (FMC/FTD) Security Intelligence feeds.** Network feed:
  `ip.txt` (or a vendor's `ip.txt`). URL or DNS feed: `domains.txt` (or a vendor's `domains.txt`), because these lists do not accept
  `*.` wildcards. Check in your FMC version how an entry matches subdomains
  before relying on it.
- **Catalyst 9800 WLC URL filters** (pre-auth or redirect ACLs). URL filter
  lists hold a limited number of entries. Check the platform limit against
  the line count of `domains.txt`, and use a curated subset (enrollment and
  push hosts) if it does not fit.
- **ISE downloadable ACLs.** IP only: `ip.txt`. Apple's app and content
  downloads also use CDNs outside `17.0.0.0/8`, and Google publishes no fixed
  ranges for Android Enterprise or FCM, so an IP-only policy cannot fully
  allow Apple or Google traffic. Use an FQDN-capable enforcement point for
  those.

## SSL/TLS inspection bypass

All three vendors say their device traffic breaks under TLS interception:

- **Microsoft:** not supported for `*.manage.microsoft.com`, `*.dm.microsoft.com`
  and the Device Health Attestation hosts (`*.attest.azure.net`); also not
  supported for Defender for Endpoint and Endpoint Privilege Management endpoints.
- **Apple:** "Apple services will fail any connection that uses HTTPS
  Interception". Bypass every host in the Apple rows of `endpoints.csv`.
- **Google:** traffic to the listed endpoints should bypass SSL inspection.
  FCM (`mtalk*.google.com`, ports 5228-5230) cannot be proxied and needs a
  NAT/stateful timeout of at least 30 minutes.

## Google IP ranges

`google/ip.txt` covers all Google-owned ranges that are not Google Cloud
customer space: hundreds of prefixes. Google states it has no static IP list
for these services. Use it only where an IP list is the sole option.

## Local use

```bash
python3 scripts/build.py                         # fetch live, write output/
python3 scripts/build.py --offline tests/fixtures  # use saved snapshots
python3 -m unittest discover -s tests -v          # parser tests
```

Standard library only, Python 3.10 or later.

## When a vendor page changes

1. Refresh the snapshot, for example:
   `curl -sSL -A "Mozilla/5.0" -o tests/fixtures/microsoft.html https://learn.microsoft.com/en-us/intune/fundamentals/endpoints`
2. Redact the vendors' embedded browser API keys (the Google page has some):
   `python3 -c "import re,sys;p=sys.argv[1];s=open(p).read();open(p,'w').write(re.sub(r'AIza[0-9A-Za-z_-]{35}','REDACTED_GOOGLE_PAGE_KEY',s))" tests/fixtures/google.html`
   A test fails if any key is left.
3. Run the tests. Failing residual checks list exactly which entries appeared or disappeared.
4. Check those entries on the page, then update the expected sets in `tests/test_build.py`.
5. For Google, regenerate `sources/google-android.txt` from the new snapshot.
