import time 
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import requests
from phishguard.threat_intel import lookup_url
from phishguard.risk_engine import evaluate_url
from phishguard.forensics import OFFICIAL_DOMAINS 

URLHAUS_AUTH_KEY = os.getenv('URLHAUS_AUTH_KEY', '')

fails = 0

def check(label, got, pred, desc):
    global fails
    ok = pred(got)
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    print(f"         got:  {got}")
    if not ok:
        print(f"         want: {desc}")

print(" ===========Test 1: clean URL=============")
r = lookup_url("https://google.com", official_domains= OFFICIAL_DOMAINS)
print(f"  sources_checked={r['sources_checked']}  status={r['status']}")
check("sources_checked >= 2", r['sources_checked'],
      lambda x: x >= 2,
      "both URLhaus and OTX should be queried")
check("google.com clear", r['status'],
      lambda x: x in ('clear', 'error'),
      "status should be 'clear' (or 'error' if both unreachable)")

print("\n ==============Test 2: known-bad URL from URLhaus recent list=============== ")
bad_url = None
if not URLHAUS_AUTH_KEY:
    print("  SKIPPED: URLHAUS_AUTH_KEY not set")
else:
    try:
        feed = requests.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            headers={'Auth-Key': URLHAUS_AUTH_KEY,
                     'User-Agent': 'PhishGuard-test/1.0'},
            timeout=10,
        )
        feed.raise_for_status()
        entries = feed.json().get('urls', [])
        if not entries:
            raise ValueError("URLhaus recent list empty")
        online = [e for e in entries if e.get('url_status') == 'online'] or entries
        hit_res = None
        for entry in online[:5]:
            cand = entry.get('url')
            if not cand:
                continue
            time.sleep(1.0)
            r = lookup_url(cand)
            if r['status'] == 'hit':
                bad_url = cand
                hit_res = r
                break
        if bad_url is None:
            bad_url = online[0].get('url')
            hit_res = lookup_url(bad_url)
        print(f"  URL: {bad_url[:90]}")
        r = hit_res
        check("URLhaus hit fires", r['status'],
              lambda x: x == 'hit',
              "status should be 'hit'")
        if r['status'] == 'hit':
            print(f"         message: {r['message']}")
            print(f"         sources that hit: "
                  f"{[h['source'] for h in r.get('hits', [])]}")
    except Exception as e:
        print(f"  SKIPPED: {e}")

print("\n=== Test 3: OTX-only URL (a PhishTank-style phish on a non-URLhaus feed) ===")
otx_test = "http://paypal.com.secure-login-verify.xyz/"
r = lookup_url(otx_test, official_domains=OFFICIAL_DOMAINS)
print(f"  status={r['status']}  sources_checked={r['sources_checked']}")
for h in r.get('hits', []):
    print(f"         hit from {h['source']}: {h['message']}")
print(f"  message: {r['message']}")
check("OTX well-formed response", r['sources_checked'],
      lambda x: x >= 2,
      "OTX should have been queried")

print("\n=== Test 4: end-to-end via evaluate_url (bad_url from Test 2) ===")
if bad_url:
    r = evaluate_url(bad_url, ml_phish_prob=0.1)
    print(f"  tier={r['tier']}  score={r['risk_score']}")
    check("tier is phishing", r['tier'],
          lambda x: x == 'phishing',
          "threat-intel hit (+70) should force phishing tier")
    check("dangers mentions URLhaus or OTX",
          any('URLhaus' in d or 'OTX' in d for d in r['dangers']),
          lambda x: x is True,
          "dangers should mention the specific source")
else:
    print("  SKIPPED")

print("\n=== Test 5: evaluate_url correctly filters google.com ===")
r = evaluate_url("https://google.com", ml_phish_prob=0.05)
ti = r.get('threat_intel', {})
print(f"  threat_intel.status: {ti.get('status')}")
print(f"  threat_intel.message: {ti.get('message')}")
check("pipeline filters google.com at OTX",
      ti.get('status'),
      lambda x: x in ('clear', 'error'),
      "google.com must NOT be flagged as threat-intel hit in the real pipeline")
check("google.com stays safe in pipeline",
      r['tier'],
      lambda x: x == 'safe',
      "google.com should score safe")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)