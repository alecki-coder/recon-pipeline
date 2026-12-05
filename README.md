# recon-pipeline

A dependency-free Python tool that chains four recon steps into one Markdown report: subdomain enumeration, port scanning, HTTP header auditing, and CVE lookup.

> **Legal disclaimer:** This tool is for educational use and authorized security testing only. Only run it against domains you own or have explicit permission to test. The author is not responsible for misuse.

## What it does

```
domain -> subdomains -> open ports + banners -> header audit -> CVE matches -> recon-report.md
```

1. **Subdomains:** crt.sh certificate transparency lookup plus a small DNS brute force
2. **Ports:** async scan of common ports on each live host, with banner grabbing
3. **Headers:** checks web ports for key security headers (HSTS, CSP, X-Frame-Options, etc.)
4. **CVEs:** matches each banner against the NVD database for known vulnerabilities

Each step reuses the same logic as my standalone tools:
[subdomain-enumerator](https://github.com/alecki-coder/subdomain-enumerator),
[async-port-scanner](https://github.com/alecki-coder/async-port-scanner),
[headers-auditor](https://github.com/alecki-coder/headers-auditor), and
[cve-lookup](https://github.com/alecki-coder/cve-lookup).

## Requirements

- Python 3.8 or newer

## Installation

```bash
git clone https://github.com/alecki-coder/recon-pipeline.git
cd recon-pipeline
```

## Usage

```bash
python pipeline.py scanme.nmap.org
```

### Options

| Option | Description |
|--------|-------------|
| `-o`, `--output` | Report file path (default: `recon-report.md`) |
| `--max-hosts` | Max subdomains to port-scan (default: 15) |
| `--skip-cve` | Skip the CVE lookup step (fastest option) |

### Examples

```bash
# Full pipeline
python pipeline.py scanme.nmap.org

# Limit to 5 hosts, custom output name
python pipeline.py scanme.nmap.org --max-hosts 5 -o scanme-report.md

# Faster run, no CVE lookup
python pipeline.py scanme.nmap.org --skip-cve
```

## Sample report excerpt

```markdown
## 2. Open ports

**scanme.nmap.org**
- 22/tcp open -- SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
- 80/tcp open -- HTTP/1.1 200 OK | Server: Apache/2.4.7 (Ubuntu)

## 4. Possible CVEs (unverified leads)

**scanme.nmap.org:22**
- `OpenSSH 6.6`: 2 result(s) in NVD (CVE-2014-2532, CVE-2014-2653)
```

## Limitations

- CVE matches are **leads to verify manually**, not confirmed vulnerabilities.
- A full run can take a few minutes, since each step waits politely for crt.sh, DNS and the NVD API.
- The port list and wordlists are intentionally small for speed; see the standalone tools for deeper scans.

## Roadmap

- [ ] HTML report output
- [ ] Configurable port list and wordlist
- [ ] Parallel host processing

## License

MIT