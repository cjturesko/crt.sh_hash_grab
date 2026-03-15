#!/usr/bin/env python3
import requests
import re
import time
import sys
import os
import json
from collections import defaultdict
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE  = os.path.join(BASE_DIR, "phish_urls.txt")
OUTPUT_TXT  = os.path.join(BASE_DIR, "crtsh_results.txt")
FAILED_TXT  = os.path.join(BASE_DIR, "crtsh_failed.txt")
SHARED_TXT  = os.path.join(BASE_DIR, "crtsh_shared_infrastructure.txt")

DELAY_BETWEEN_DOMAINS = 2
DELAY_BETWEEN_CERTS   = 1

MAX_RETRIES  = 4
BACKOFF_BASE = 3  # seconds

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; cert-lookup-script/1.0)"
}


def defang_to_domain(raw):
    domain = raw.strip()
    domain = domain.replace("https://", "").replace("http://", "")
    domain = domain.split("/")[0].split("?")[0].split("#")[0]
    domain = domain.replace("[.]", ".")
    return domain


def load_domains(filepath):
    if not os.path.exists(filepath):
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)

    with open(filepath, "r") as f:
        lines = [line.strip() for line in f if line.strip()]

    domains = []
    for line in lines:
        domain = defang_to_domain(line)
        if domain:
            domains.append(domain)

    print(f"[*] Loaded {len(domains)} domain(s) from {filepath}")
    return domains


def request_with_retry(url, context_label):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.get(url, headers=HEADERS, timeout=20)

            if response.status_code == 200:
                return response

            elif response.status_code in (503, 502, 429):
                wait = BACKOFF_BASE * (2 ** (attempt - 1))
                print(f"    [WARN] HTTP {response.status_code} for {context_label} "
                      f"(attempt {attempt}/{MAX_RETRIES}) - retrying in {wait}s...")
                time.sleep(wait)

            else:
                print(f"    [WARN] HTTP {response.status_code} for {context_label} - not retrying")
                return None

        except requests.exceptions.Timeout:
            wait = BACKOFF_BASE * (2 ** (attempt - 1))
            print(f"    [WARN] Timeout for {context_label} "
                  f"(attempt {attempt}/{MAX_RETRIES}) - retrying in {wait}s...")
            time.sleep(wait)

        except requests.exceptions.RequestException as e:
            print(f"    [WARN] Request error for {context_label}: {e} - not retrying")
            return None

    print(f"    [FAIL] Gave up on {context_label} after {MAX_RETRIES} attempts")
    return None


def get_cert_ids(domain):
    """Step 1: get all cert IDs + metadata from the JSON endpoint."""
    url = f"https://crt.sh/?q={domain}&output=json"
    response = request_with_retry(url, f"domain {domain}")
    if not response:
        return []
    try:
        results = response.json()
        seen_ids = {}
        for cert in results:
            cid = str(cert.get("id"))
            if cid and cid not in seen_ids:
                seen_ids[cid] = {
                    "id":          cid,
                    "not_before":  cert.get("not_before", ""),
                    "not_after":   cert.get("not_after", ""),
                    "issuer_name": cert.get("issuer_name", ""),
                }
        return list(seen_ids.values())
    except json.JSONDecodeError:
        print(f"  [WARN] JSON decode error for {domain}")
        return []


def get_sha256_for_cert(cert_id):
    """Step 2: fetch individual cert page and scrape the SHA256."""
    url = f"https://crt.sh/?id={cert_id}"
    response = request_with_retry(url, f"cert ID {cert_id}")
    if not response:
        return None

    matches = re.findall(
        r'([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31})',
        response.text
    )
    if matches:
        return matches[0].replace(":", "").upper()

    matches_plain = re.findall(r'\b([0-9A-Fa-f]{64})\b', response.text)
    if matches_plain:
        return matches_plain[0].upper()

    return None


def short_issuer(issuer_name):
    """Pull just the CN= value out of the full issuer string for cleaner display."""
    if not issuer_name:
        return "Unknown"
    match = re.search(r'CN=([^,]+)', issuer_name)
    if match:
        return match.group(1).strip()
    return issuer_name.strip()


def main():
    print("=" * 60)
    print("  crt.sh Certificate SHA256 Lookup")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Input  : {INPUT_FILE}")
    print(f"  Output : {BASE_DIR}")
    print(f"  Retry attempts: {MAX_RETRIES}, backoff base: {BACKOFF_BASE}s")
    print("=" * 60)

    domains = load_domains(INPUT_FILE)
    output_lines   = []
    failed_entries = []

    sha256_to_entries  = defaultdict(list)
    issuer_to_domains  = defaultdict(set)
    date_to_domains    = defaultdict(set)

    total_certs = 0

    for i, domain in enumerate(domains, 1):
        print(f"\n[{i}/{len(domains)}] Querying: {domain}")

        cert_metas = get_cert_ids(domain)
        if not cert_metas:
            print(f"  [-] No cert IDs found")
            output_lines.append(f"{domain}  NO_RESULTS")
            if i < len(domains):
                time.sleep(DELAY_BETWEEN_DOMAINS)
            continue

        print(f"  [*] Found {len(cert_metas)} cert ID(s) - fetching SHA256 for each...")

        seen_sha256_this_domain = set()
        found = 0

        for j, meta in enumerate(cert_metas):
            cert_id    = meta["id"]
            not_before = meta["not_before"][:10] if meta["not_before"] else ""
            not_after  = meta["not_after"][:10]  if meta["not_after"]  else ""
            issuer     = meta["issuer_name"]
            issuer_cn  = short_issuer(issuer)

            sha256 = get_sha256_for_cert(cert_id)

            if sha256 and sha256 not in seen_sha256_this_domain:
                seen_sha256_this_domain.add(sha256)
                sha256_to_entries[sha256].append({
                    "domain":     domain,
                    "not_before": not_before,
                    "not_after":  not_after,
                    "issuer":     issuer_cn,
                })
                issuer_to_domains[issuer_cn].add(domain)
                if not_before:
                    date_to_domains[not_before].add(domain)

                print(f"    [{j+1}/{len(cert_metas)}] ID {cert_id}")
                print(f"         SHA256  : {sha256}")
                print(f"         Issued  : {not_before}  Expires: {not_after}")
                print(f"         Issuer  : {issuer_cn}")

                output_lines.append(
                    f"{domain}  {sha256}  issued={not_before}  expires={not_after}  issuer={issuer_cn}"
                )
                found += 1

            elif sha256 in seen_sha256_this_domain:
                print(f"    [{j+1}/{len(cert_metas)}] ID {cert_id} -> duplicate within domain, skipped")
            else:
                print(f"    [{j+1}/{len(cert_metas)}] ID {cert_id} -> failed after retries")
                failed_entries.append((domain, cert_id, "SHA256 not found after retries"))

            if j < len(cert_metas) - 1:
                time.sleep(DELAY_BETWEEN_CERTS)

        if found == 0:
            output_lines.append(f"{domain}  NO_SHA256_FOUND")

        total_certs += found
        print(f"  [+] {found} unique SHA256(s) for {domain}")

        if i < len(domains):
            time.sleep(DELAY_BETWEEN_DOMAINS)

    # --- Cross-domain analysis ---
    shared       = {sha: entries for sha, entries in sha256_to_entries.items() if len(entries) > 1}
    truly_unique = len(sha256_to_entries) - len(shared)

    print("\n" + "=" * 60)
    print("  Cross-domain analysis")
    print("=" * 60)
    print(f"  Total SHA256s          : {len(sha256_to_entries)}")
    print(f"  Unique to one domain   : {truly_unique}")
    print(f"  Shared across domains  : {len(shared)}")

    print(f"\n  Issuer breakdown (domains per CA):")
    for issuer_cn, doms in sorted(issuer_to_domains.items(), key=lambda x: -len(x[1])):
        print(f"    {len(doms):>3} domain(s)  ->  {issuer_cn}")

    clustered_dates = {d: doms for d, doms in date_to_domains.items() if len(doms) > 1}
    if clustered_dates:
        print(f"\n  Issuance date clusters (multiple domains, same day):")
        for date, doms in sorted(clustered_dates.items(), key=lambda x: -len(x[1])):
            print(f"    {date}  ->  {len(doms)} domain(s): {', '.join(sorted(doms))}")

    if shared:
        print(f"\n  [!] Shared certificates (same cert on multiple domains):")
        for sha, entries in sorted(shared.items(), key=lambda x: -len(x[1])):
            print(f"\n      SHA256 : {sha}")
            for e in entries:
                print(f"        {e['domain']}  issued={e['not_before']}  issuer={e['issuer']}")

    # Write main results
    with open(OUTPUT_TXT, "w", encoding="utf-8") as f:
        f.write(f"# crt.sh lookup results - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# Format: domain  SHA256  issued=  expires=  issuer=\n\n")
        for line in output_lines:
            f.write(line + "\n")

    # Write shared infrastructure report
    if shared or clustered_dates:
        with open(SHARED_TXT, "w", encoding="utf-8") as f:
            f.write(f"# Shared infrastructure report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            if clustered_dates:
                f.write("## Issuance date clusters\n")
                f.write("# Same-day cert issuance across multiple domains suggests bulk registration\n\n")
                for date, doms in sorted(clustered_dates.items(), key=lambda x: -len(x[1])):
                    f.write(f"Date: {date}  ({len(doms)} domains)\n")
                    for d in sorted(doms):
                        f.write(f"  {d}\n")
                    f.write("\n")

            if shared:
                f.write("## Shared SHA256 certificates\n")
                f.write("# Same cert reused across multiple domains = almost certainly same operator\n\n")
                for sha, entries in sorted(shared.items(), key=lambda x: -len(x[1])):
                    f.write(f"SHA256: {sha}\n")
                    for e in entries:
                        f.write(f"  {e['domain']}  issued={e['not_before']}  issuer={e['issuer']}\n")
                    f.write("\n")

    # Write failed
    if failed_entries:
        with open(FAILED_TXT, "w", encoding="utf-8") as f:
            f.write(f"# Failed cert lookups - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Format: domain  cert_id  reason\n\n")
            for domain, cert_id, reason in failed_entries:
                f.write(f"{domain}  {cert_id}  {reason}\n")

    print("\n" + "=" * 60)
    print(f"  Done. {total_certs} SHA256(s) across {len(domains)} domain(s)")
    print(f"  Results      : {OUTPUT_TXT}")
    if shared or clustered_dates:
        print(f"  Shared infra : {SHARED_TXT}")
    if failed_entries:
        print(f"  Failed       : {FAILED_TXT}  ({len(failed_entries)} cert(s))")
    print("=" * 60)


if __name__ == "__main__":
    main()
