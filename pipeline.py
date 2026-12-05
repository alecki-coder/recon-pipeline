#!/usr/bin/env python3
"""
recon-pipeline
Chains subdomain enumeration, port scanning, header auditing and CVE lookup
into one Markdown report. Uses only the Python standard library.

Use only on domains you own or are explicitly authorized to test.
"""

import argparse
import asyncio
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------

SUB_WORDS = [
    "www", "mail", "ftp", "smtp", "webmail", "admin", "portal", "api", "dev",
    "test", "staging", "beta", "demo", "app", "blog", "shop", "cdn", "static",
    "vpn", "remote", "ns1", "ns2", "git", "jenkins", "docs", "support",
    "status", "dashboard", "login", "secure", "m", "mobile",
]

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389,
            5432, 8080, 8443]
HTTP_PORTS = {80, 8080}
TLS_PORTS = {443, 8443}

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BANNER_PATTERN = re.compile(r"([A-Za-z][A-Za-z0-9.-]*)[/_ ]v?(\d[\d.]*)")
STRIP_PREFIXES = [re.compile(r"^SSH-\d\.\d-", re.I)]
SKIP_WORDS = {"http", "https", "ssh", "ssh-2.0", "hostname", "ubuntu"}

HEADER_NAMES = [
    "strict-transport-security", "content-security-policy",
    "x-frame-options", "x-content-type-options", "referrer-policy",
]


def log(msg):
    print(f"[*] {msg}")


# ---------------------------------------------------------------------------
# Step 1: subdomain enumeration (crt.sh + small brute force)
# ---------------------------------------------------------------------------

def crtsh_subdomains(domain, timeout=30):
    query = urllib.parse.quote("%." + domain)
    url = f"https://crt.sh/?q={query}&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": "recon-pipeline/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        print(f"    [!] crt.sh failed: {exc}", file=sys.stderr)
        return set()
    found = set()
    for entry in data:
        for name in entry.get("name_value", "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return found


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return host, sorted({info[4][0] for info in infos})
    except (socket.gaierror, UnicodeError):
        return host, []


def enumerate_subdomains(domain, threads=50):
    log(f"Step 1/4: enumerating subdomains of {domain} ...")
    candidates = crtsh_subdomains(domain)
    candidates |= {f"{w}.{domain}" for w in SUB_WORDS}
    candidates.add(domain)

    live = {}
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(resolve_host, h) for h in sorted(candidates)]
        for future in as_completed(futures):
            host, ips = future.result()
            if ips:
                live[host] = ips
    log(f"  found {len(live)} live host(s)")
    return live


# ---------------------------------------------------------------------------
# Step 2: port scanning (async, top ports, banner grab)
# ---------------------------------------------------------------------------

async def read_banner(reader, writer, host, is_http):
    try:
        if is_http:
            request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            writer.write(request.encode())
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), 3.0)
        text = data.decode("utf-8", "ignore").replace("\r", "")
        lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
        if not lines:
            return ""
        if is_http:
            status = lines[0]
            server = next((ln for ln in lines if ln.lower().startswith("server:")), "")
            return f"{status} | {server}" if server else status
        return lines[0][:80]
    except Exception:
        return ""


async def scan_one_port(ip, host, port, timeout, sem):
    async with sem:
        use_tls = port in TLS_PORTS
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host),
                    timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout
                )
        except Exception:
            return None
        banner = await read_banner(reader, writer, host, use_tls or port in HTTP_PORTS)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return port, banner


async def scan_host_ports(host, ip, concurrency=100, timeout=1.5):
    sem = asyncio.Semaphore(concurrency)
    tasks = [scan_one_port(ip, host, p, timeout, sem) for p in TOP_PORTS]
    results = [r for r in await asyncio.gather(*tasks) if r]
    return sorted(results)


def scan_all_hosts(live_hosts, concurrency=100, timeout=1.5):
    log(f"Step 2/4: port-scanning {len(live_hosts)} host(s) "
        f"({len(TOP_PORTS)} ports each) ...")

    async def run_all():
        results = {}
        for host, ips in live_hosts.items():
            results[host] = await scan_host_ports(host, ips[0], concurrency, timeout)
            if results[host]:
                print(f"    {host}: {len(results[host])} open port(s)")
        return results

    results = asyncio.run(run_all())
    total_open = sum(len(v) for v in results.values())
    log(f"  found {total_open} open port(s) total")
    return results


# ---------------------------------------------------------------------------
# Step 3: header audit (hosts with 80/443/8080/8443 open)
# ---------------------------------------------------------------------------

def audit_headers_for(host, port):
    scheme = "https" if port in TLS_PORTS else "http"
    url = f"{scheme}://{host}" + (f":{port}" if port not in (80, 443) else "")
    request = urllib.request.Request(url, headers={"User-Agent": "recon-pipeline/0.1"})
    ctx = None
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=10, context=ctx) as response:
            headers = response.headers
    except urllib.error.HTTPError as exc:
        headers = exc.headers
    except Exception as exc:
        return url, None, str(exc)

    present = {k.lower() for k in headers.keys()}
    missing = [h for h in HEADER_NAMES if h not in present]
    return url, missing, None


def audit_all_headers(port_results):
    log("Step 3/4: auditing security headers on web ports ...")
    web_targets = []
    for host, ports in port_results.items():
        for port, _ in ports:
            if port in HTTP_PORTS | TLS_PORTS:
                web_targets.append((host, port))

    audits = {}
    for host, port in web_targets:
        url, missing, error = audit_headers_for(host, port)
        audits[url] = (missing, error)
        if error:
            print(f"    {url}: could not connect ({error})")
        else:
            print(f"    {url}: {len(missing)}/{len(HEADER_NAMES)} key headers missing")
    log(f"  audited {len(audits)} web endpoint(s)")
    return audits


# ---------------------------------------------------------------------------
# Step 4: CVE lookup (banners -> NVD)
# ---------------------------------------------------------------------------

def strip_known_prefixes(banner):
    for pattern in STRIP_PREFIXES:
        banner = pattern.sub("", banner)
    return banner


def extract_candidates(banner):
    banner = strip_known_prefixes(banner)
    candidates, seen = [], set()
    for match in BANNER_PATTERN.finditer(banner):
        name, version = match.group(1), match.group(2)
        key = (name.lower(), version)
        if name.lower() in SKIP_WORDS or key in seen:
            continue
        seen.add(key)
        candidates.append((name, version))
    return candidates


def query_nvd(keyword, timeout=15):
    params = {"keywordSearch": keyword, "resultsPerPage": "3"}
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    request = urllib.request.Request(url, headers={"User-Agent": "recon-pipeline/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def cve_for_banner(banner):
    candidates = extract_candidates(banner)
    findings = []
    for name, version in candidates:
        keyword = f"{name} {version}"
        data = query_nvd(keyword)
        total = (data or {}).get("totalResults", 0)
        if not total:
            parts = version.split(".")
            if len(parts) > 2:
                short = f"{name} {'.'.join(parts[:2])}"
                time.sleep(1)
                data = query_nvd(short)
                keyword = short
                total = (data or {}).get("totalResults", 0)
        if total:
            cve_ids = [v["cve"]["id"] for v in data.get("vulnerabilities", [])[:3]]
            findings.append((keyword, total, cve_ids))
        time.sleep(1)
    return findings


def lookup_all_cves(port_results):
    log("Step 4/4: checking banners against NVD ...")
    findings = {}
    banners_checked = 0
    for host, ports in port_results.items():
        for port, banner in ports:
            if not banner:
                continue
            banners_checked += 1
            results = cve_for_banner(banner)
            if results:
                findings[f"{host}:{port}"] = results
    log(f"  checked {banners_checked} banner(s), "
        f"{len(findings)} with possible CVE matches")
    return findings


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_report(domain, live_hosts, port_results, header_audits, cve_findings):
    lines = []
    lines.append(f"# Recon report: {domain}")
    lines.append(f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    lines.append(
        "> For education and authorized testing only. Only run this against "
        "targets you own or have explicit permission to test.\n"
    )

    lines.append("## 1. Subdomains\n")
    lines.append(f"{len(live_hosts)} live host(s) found.\n")
    for host, ips in sorted(live_hosts.items()):
        lines.append(f"- `{host}` -> {', '.join(ips)}")

    lines.append("\n## 2. Open ports\n")
    any_ports = False
    for host, ports in sorted(port_results.items()):
        if not ports:
            continue
        any_ports = True
        lines.append(f"\n**{host}**")
        for port, banner in ports:
            tail = f" -- {banner}" if banner else ""
            lines.append(f"- {port}/tcp open{tail}")
    if not any_ports:
        lines.append("No open ports found among the scanned hosts.")

    lines.append("\n## 3. Security headers\n")
    if header_audits:
        for url, (missing, error) in sorted(header_audits.items()):
            if error:
                lines.append(f"- `{url}`: could not connect ({error})")
            elif missing:
                lines.append(f"- `{url}`: missing {', '.join(missing)}")
            else:
                lines.append(f"- `{url}`: all key headers present")
    else:
        lines.append("No web ports found to audit.")

    lines.append("\n## 4. Possible CVEs (unverified leads)\n")
    if cve_findings:
        for target, results in sorted(cve_findings.items()):
            lines.append(f"\n**{target}**")
            for keyword, total, cve_ids in results:
                ids = ", ".join(cve_ids) if cve_ids else "see NVD"
                lines.append(f"- `{keyword}`: {total} result(s) in NVD ({ids})")
    else:
        lines.append("No banner matched a known product/version pattern, "
                     "or no CVEs were found.")

    lines.append(
        "\n---\n*Generated by [recon-pipeline]"
        "(https://github.com/alecki-coder/recon-pipeline). "
        "CVE matches are leads to verify manually, not confirmed vulnerabilities.*"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Chain subdomain enum, port scan, header audit and CVE "
                   "lookup into one report."
    )
    parser.add_argument("domain", help="Target domain, e.g. scanme.nmap.org")
    parser.add_argument("-o", "--output", default="recon-report.md",
                        help="Report file path (default: recon-report.md)")
    parser.add_argument("--max-hosts", type=int, default=15,
                        help="Max subdomains to port-scan (default: 15)")
    parser.add_argument("--skip-cve", action="store_true",
                        help="Skip the CVE lookup step (fastest)")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    start = time.time()

    live_hosts = enumerate_subdomains(domain)
    if not live_hosts:
        print("[!] No live hosts found, stopping.", file=sys.stderr)
        sys.exit(1)

    hosts_to_scan = dict(list(live_hosts.items())[: args.max_hosts])
    if len(live_hosts) > args.max_hosts:
        log(f"Limiting port scan to {args.max_hosts} of {len(live_hosts)} "
            f"hosts (use --max-hosts to change)")

    port_results = scan_all_hosts(hosts_to_scan)
    header_audits = audit_all_headers(port_results)
    cve_findings = {} if args.skip_cve else lookup_all_cves(port_results)

    report = build_report(domain, live_hosts, port_results, header_audits,
                          cve_findings)
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(report)

    elapsed = time.time() - start
    log(f"Done in {elapsed:.1f}s. Report saved to {args.output}")


if __name__ == "__main__":
    main()