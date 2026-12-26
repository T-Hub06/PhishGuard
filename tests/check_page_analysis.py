import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from phishguard.page_analyzer import analyze_page
from phishguard.risk_engine import evaluate_url
from phishguard.forensics import TARGET_BRANDS

fails = 0

def check(label, got, pred, desc):
    global fails
    ok = pred(got)
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print(f"         got:  {got}")
        print(f"         want: {desc}")


# --- Test 1: legit login page -----------------------------------------
print("=== Test 1: legit login page (github.com/login) ===")
r = analyze_page("https://github.com/login", TARGET_BRANDS)
print(f"  status={r.get('status')}  message={r.get('message')}")
sig = r.get('signals', {})
print(f"  password_input={sig.get('has_password_input')}, "
      f"cross_origin={sig.get('cross_origin_form')}, "
      f"brand_in_title={sig.get('brand_in_title')}")
check("password input detected", sig.get('has_password_input'),
      lambda x: x is True,
      "github.com/login must have a password field")

# --- Test 2: end-to-end — legit login must NOT become phishing --------
print("\n=== Test 2: end-to-end via evaluate_url (github.com/login) ===")
r = evaluate_url("https://github.com/login", ml_phish_prob=0.1)
print(f"  tier={r['tier']}  score={r['risk_score']}")
print(f"  page key present: {'page' in r}")
p_signals = r.get('page', {}).get('signals', {})
print(f"  page signals from return: "
      f"password={p_signals.get('has_password_input')}, "
      f"meta_refresh={p_signals.get('meta_refresh_url')}")

check("page key in return dict", 'page' in r,
      lambda x: x is True, "evaluate_url must include 'page' in its return dict")
check("github login stays safe", r['tier'],
      lambda x: x == 'safe',
      "a real login page with a password field must NOT be classified as phishing")

# --- Test 3: legit non-login page has no password field ---------------
print("\n=== Test 3: legit non-login page (example.com) ===")
r = analyze_page("https://example.com", TARGET_BRANDS)
sig = r.get('signals', {})
print(f"  status={r.get('status')}  message={r.get('message')}")
check("example.com no password", sig.get('has_password_input'),
      lambda x: x is not True,
      "example.com homepage shouldn't have a password field")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)