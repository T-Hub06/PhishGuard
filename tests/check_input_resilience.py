import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.risk_engine import evaluate_url
from phishguard.forensics import detect_typosquatting

fails = 0

def check(label, pred, desc):
    global fails
    ok = pred()
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print(f"         want: {desc}")

print("=== Test 1: malformed URLs do not crash ===")
for bad in ["http://[invalid", "", "   ", "http://", "://no-scheme"]:
    try:
        r = evaluate_url(bad, ml_phish_prob=0.1)
        crashed = False
    except Exception as e:
        crashed = True
        print(f"  CRASH on {bad!r}: {e}")
    check(f"no crash on {bad!r}", lambda: not crashed, "must not raise")

print("\n=== Test 2: empty URL returns caution ===")
r = evaluate_url("", ml_phish_prob=0.1)
print(f"  tier={r['tier']}  verdict={r['verdict']}")
check("empty URL is caution", lambda: r['tier'] == 'caution', "should return caution, not crash")

print("\n=== Test 3: malformed IPv6 returns caution ===")
r = evaluate_url("http://[invalid", ml_phish_prob=0.1)
print(f"  tier={r['tier']}  verdict={r['verdict']}")
check("malformed IPv6 is caution", lambda: r['tier'] == 'caution', "should return caution")

print("\n=== Test 4: IP address gets explicit danger ===")
r = evaluate_url("http://123.11.200.219:55499/bin.sh", ml_phish_prob=0.7)
print(f"  tier={r['tier']}  score={r['risk_score']}")
print(f"  dangers: {r['dangers']}")
check("IP danger fires", lambda: any('raw IP' in d for d in r['dangers']), "should mention raw IP")
check("IP URL is phishing", lambda: r['tier'] == 'phishing', "IP + port + HTTP should be phishing")

print("\n=== Test 5: short-token typosquat fixed ===")
r = detect_typosquatting("tiny-utilities.xyz")
print(f"  is_typosquat={r['is_typosquat']}  brand={r['targeted_brand']}")
check("tiny-utilities not flagged", lambda: r['is_typosquat'] is False, "no more 'tiny' vs 'ING' FP")

print("\n=== Test 6: real typosquat still fires ===")
r = detect_typosquatting("arnazon-support-login.com")
print(f"  is_typosquat={r['is_typosquat']}  brand={r['targeted_brand']}  sev={r['severity']}")
check("arnazon still flagged", lambda: r['is_typosquat'] is True, "dist=1 still fires")
check("arnazon is high severity", lambda: r['severity'] == 'high', "unchanged")

r = detect_typosquatting("g00gle.com")
print(f"  g00gle: is_typo={r['is_typosquat']}  brand={r['targeted_brand']}")
check("g00gle still flagged", lambda: r['is_typosquat'] is True, "dist=2 len=6 still fires")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)