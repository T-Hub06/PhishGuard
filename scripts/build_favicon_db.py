import datetime
import hashlib
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.forensics import OFFICIAL_DOMAINS, TARGET_BRANDS

USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_OUT_PATH = os.path.join(_PROJECT_ROOT, 'data', 'brand_favicons.json')

_FAVICON_PATHS = [
    '/favicon.ico',
    '/apple-touch-icon.png',
    '/favicon.png',
    '/apple-touch-icon-precomposed.png',
    '/android-chrome-192x192.png',
    '/favicon.svg',
]


def brand_from_domain(domain):
    low = domain.lower()
    first_label = low.split('.')[0]
    if first_label in TARGET_BRANDS:
        return first_label.upper()
    for brand in TARGET_BRANDS:
        if brand in first_label or first_label.startswith(brand):
            return brand.upper()
    return first_label.upper()


def _hash_bytes(content):
    if not content or len(content) < 100:
        return None
    return hashlib.sha256(content).hexdigest()


def _fetch_url_hash(url):
    try:
        r = requests.get(url, headers={'User-Agent': USER_AGENT}, timeout=5.0, stream=True)
        if r.status_code != 200:
            r.close()
            return None
        content = b''
        for chunk in r.iter_content(chunk_size=4096):
            content += chunk
            if len(content) > 500_000:
                break
        r.close()
        return _hash_bytes(content)
    except Exception:
        return None


def _extract_icon_links(html, base_url):
    urls = []
    try:
        soup = BeautifulSoup(html, 'html.parser')
        for link in soup.find_all('link'):
            rel = link.get('rel') or []
            if isinstance(rel, str):
                rel = [rel]
            if any('icon' in str(r).lower() for r in rel):
                href = link.get('href')
                if href:
                    urls.append(urljoin(base_url, href))
    except Exception:
        pass
    parsed = urlparse(base_url)
    if parsed.scheme and parsed.netloc:
        for path in _FAVICON_PATHS:
            urls.append(f'{parsed.scheme}://{parsed.netloc}{path}')
    return urls


def _fetch_favicon_hash(domain):
    base = f'https://{domain}/'
    html = ''
    try:
        r = requests.get(base, headers={'User-Agent': USER_AGENT}, timeout=5.0)
        if r.status_code == 200:
            html = r.text[:200_000]
        r.close()
    except Exception:
        pass

    seen = set()
    for url in _extract_icon_links(html, base):
        if url in seen:
            continue
        seen.add(url)
        h = _fetch_url_hash(url)
        if h:
            return domain, h
    return domain, None


def main():
    domains = sorted(OFFICIAL_DOMAINS)
    print(f"Fetching favicons for {len(domains)} official domains...")

    entries = {}
    failures = []

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = [pool.submit(_fetch_favicon_hash, d) for d in domains]
        for i, fut in enumerate(futures, 1):
            try:
                domain, h = fut.result()
            except Exception:
                failures.append(domain)
                continue
            if h:
                entries[h] = brand_from_domain(domain)
            else:
                failures.append(domain)
            if i % 20 == 0:
                print(f"  {i}/{len(domains)}  hashes={len(entries)}")

    os.makedirs(os.path.dirname(_OUT_PATH), exist_ok=True)
    with open(_OUT_PATH, 'w', encoding='utf-8') as f:
        json.dump(
            {
                'version': 2,
                'built_at': datetime.datetime.now().isoformat(),
                'domain_count': len(domains),
                'hash_count': len(entries),
                'entries': entries,
            },
            f,
            indent=2,
        )

    print(f"\nDone.")
    print(f"  Hash count: {len(entries)} (from {len(domains)} domains)")
    print(f"  Failures:   {len(failures)}")
    print(f"  Saved to:   {_OUT_PATH}")


if __name__ == '__main__':
    main()