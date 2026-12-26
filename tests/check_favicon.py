import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.favicon_db import lookup_favicon, reload as reload_db
from phishguard.page_analyzer import analyze_page
from phishguard.forensics import TARGET_BRANDS, OFFICIAL_DOMAINS
from phishguard.risk_engine import evaluate_url

fails = 0

def check(label, pred, desc):
    global fails
    ok = pred()
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print(f"         want: {desc}")


print("=== Test 1: favicon DB present ===")
db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       'data', 'brand_favicons.json')
check("DB file exists",
      lambda: os.path.exists(db_path),
      "run scripts/build_favicon_db.py first")

if os.path.exists(db_path):
    with open(db_path) as f:
        db = json.load(f)
    entries = db.get('entries', {})
    print(f"  hash count: {len(entries)}")
    check("has >= 50 entries", lambda: len(entries) >= 50, "at least 50 brand favicons")

    sample_hash, sample_brand = next(iter(entries.items()))
    check("lookup returns brand",
          lambda: lookup_favicon(sample_hash) == sample_brand,
          f"lookup_favicon({sample_hash[:16]}...) == {sample_brand}")

check("unknown hash → None",
      lambda: lookup_favicon('0' * 64) is None,
      "fake hash should return None")
check("empty hash → None",
      lambda: lookup_favicon('') is None,
      "empty hash should return None")

print("\n=== Test 2: page_analyzer favicon extraction (github.com) ===")
r = analyze_page("https://github.com", TARGET_BRANDS)
sig = r.get('signals', {})
print(f"  status={r.get('status')}")
print(f"  favicon_hash={sig.get('favicon_hash')}")
print(f"  favicon_match={sig.get('favicon_match')}")

check("page analyzed OK", lambda: r.get('status') == 'ok', "status must be 'ok'")
check("favicon_hash present",
      lambda: sig.get('favicon_hash') is not None,
      "github.com serves a favicon")
check("favicon_match present",
      lambda: sig.get('favicon_match') is not None,
      "github favicon should be in our DB")
check("favicon_match is GITHUB",
      lambda: sig.get('favicon_match') == 'GITHUB',
      "github.com favicon maps to GITHUB")


print("\n=== Test 3: official domain stays safe ===")
r = evaluate_url("https://github.com", ml_phish_prob=0.05)
print(f"  tier={r['tier']}  score={r['risk_score']}")
check("github.com stays safe",
      lambda: r['tier'] == 'safe',
      "official domain with matching favicon must not be flagged")

print("\n=== Test 4: synthetic impersonation (page analyzer mocked) ===")
from unittest.mock import patch

fake_page = {
    'status': 'ok',
    'final_url': 'https://tiny-utilities.xyz/',
    'signals': {
        'favicon_match': 'GITHUB',
        'favicon_hash': 'a' * 64,
        'has_password_input': False,
        'cross_origin_form': [],
        'meta_refresh_url': None,
        'js_redirect_url': None,
        'hidden_external_iframes': [],
        'brand_in_title': None,
        'suspicious_js': False,
        'forms_count': 0,
        'page_size': 5000,
    },
    'message': 'mocked',
}

with patch('phishguard.risk_engine.analyze_page', return_value=fake_page):
    r = evaluate_url("https://tiny-utilities.xyz/", ml_phish_prob=0.05)

print(f"  tier={r['tier']}  score={r['risk_score']}")
print(f"  dangers: {r['dangers'][:2]}")
check("favicon-based phishing detected",
      lambda: r['tier'] == 'phishing',
      "unrelated domain with brand favicon should be phishing")
check("danger message mentions favicon",
      lambda: any('avicon' in d for d in r['dangers']),
      "dangers list should mention favicon")


print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)