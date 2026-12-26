
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.forensics import (
    get_domain_age,
    check_dns_mx,
    check_ssl_certificate,
    unroll_url_redirects,
)
from phishguard.page_analyzer import analyze_page
from phishguard.forensics import TARGET_BRANDS

fails = 0

def check(label, pred, desc):
    global fails
    ok = pred()
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print(f"         want: {desc}")

print("=== Test 1: WHOIS caching (github.com) ===")
get_domain_age.cache_clear()

t0 = time.time()
r1 = get_domain_age("github.com")
dt1 = time.time() - t0
print(f"  First call:  {dt1:.2f}s")

t0 = time.time()
r2 = get_domain_age("github.com")
dt2 = time.time() - t0
print(f"  Second call: {dt2:.4f}s")

check("results identical",       lambda: r1 == r2,  "same dict both calls")
check("second call < 10 ms",     lambda: dt2 < 0.01, "cached call should be near-instant")

print("\n=== Test 2: DNS MX caching (github.com) ===")
check_dns_mx.cache_clear()

t0 = time.time()
r1 = check_dns_mx("github.com")
dt1 = time.time() - t0
print(f"  First call:  {dt1:.2f}s")

t0 = time.time()
r2 = check_dns_mx("github.com")
dt2 = time.time() - t0
print(f"  Second call: {dt2:.4f}s")

check("results identical",   lambda: r1 == r2,   "same dict both calls")
check("second call < 10 ms", lambda: dt2 < 0.01, "cached call should be instant")

print("\n=== Test 3: cross-subdomain cache sharing (WHOIS) ===")
get_domain_age.cache_clear()

t0 = time.time()
r1 = get_domain_age("github.com")
dt1 = time.time() - t0
print(f"  github.com:     {dt1:.2f}s")

t0 = time.time()
r2 = get_domain_age("api.github.com")
dt2 = time.time() - t0
print(f"  api.github.com: {dt2:.4f}s  (should share github.com's cache)")

check("subdomain shares cache", lambda: dt2 < 0.01, "api.github.com should hit github.com's cache")

print("\n=== Test 4: SSL cache (host-keyed, not root-keyed) ===")
check_ssl_certificate.cache_clear()

t0 = time.time()
r1 = check_ssl_certificate("github.com")
dt1 = time.time() - t0
print(f"  github.com first:  {dt1:.2f}s")

t0 = time.time()
r2 = check_ssl_certificate("api.github.com")
dt2 = time.time() - t0
print(f"  api.github.com:    {dt2:.2f}s  (should NOT be a cache hit)")

t0 = time.time()
r3 = check_ssl_certificate("github.com")
dt3 = time.time() - t0
print(f"  github.com again:  {dt3:.4f}s  (should hit cache)")

check("github.com cached",         lambda: dt3 < 0.01, "repeat call should be instant")
check("api.github.com NOT cached", lambda: dt2 > 0.01, "different host, different cache entry")

print("\n=== Test 5: cache_clear() ===")
get_domain_age("github.com")   
size_before = get_domain_age.cache_size()
get_domain_age.cache_clear()
size_after = get_domain_age.cache_size()
print(f"  size before: {size_before}, after: {size_after}")
check("cache cleared", lambda: size_after == 0, "cache_size must be 0 after clear")

print("\n=== Test 6: redirect caching ===")
unroll_url_redirects.cache_clear()
test_url = "https://google.com"

t0 = time.time()
r1 = unroll_url_redirects(test_url)
dt1 = time.time() - t0
print(f"  First:  {dt1:.2f}s  final={r1.get('final_url')}")

t0 = time.time()
r2 = unroll_url_redirects(test_url)
dt2 = time.time() - t0
print(f"  Second: {dt2:.4f}s")
check("redirect cached", lambda: dt2 < 0.01, "repeat redirect lookup should be instant")

print("\n=== Test 7: page analysis caching ===")
analyze_page.cache_clear()
test_url = "https://example.com"

t0 = time.time()
r1 = analyze_page(test_url, TARGET_BRANDS)
dt1 = time.time() - t0
print(f"  First:  {dt1:.2f}s  status={r1.get('status')}  size={r1.get('signals', {}).get('page_size')}")

t0 = time.time()
r2 = analyze_page(test_url, TARGET_BRANDS)
dt2 = time.time() - t0
print(f"  Second: {dt2:.4f}s")

check("page cached", lambda: dt2 < 0.01, "repeat page fetch should be instant")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)