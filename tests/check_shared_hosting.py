import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.forensics import analyze_tenant_name
from phishguard.risk_engine import evaluate_url
from phishguard.page_analyzer import analyze_page

fails = 0

def check(label, pred, desc):
    global fails
    ok = pred()
    if not ok:
        fails += 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print(f"         want: {desc}")

print("=== Test 1: analyze_tenant_name ===")

r = analyze_tenant_name("hilarious-malasada-977b46")
print(f"  hilarious-malasada-977b46: {r}")
check("autogen detected", lambda: r['is_autogen'] is True, "Netlify adj-adj-hex pattern")

r = analyze_tenant_name("paypal-verify")
print(f"  paypal-verify: {r}")
check("not autogen", lambda: r['is_autogen'] is False, "no hex suffix")

r = analyze_tenant_name("myapp")
print(f"  myapp: {r}")
check("not random", lambda: r['is_random'] is False, "short clean name")

r = analyze_tenant_name("whietlianecuador--ecuadorsurgee")
print(f"  whietlianecuador--ecuadorsurgee: {r}")
check("random detected", lambda: r['is_random'] is True, "long high-entropy")

r = analyze_tenant_name("")
print(f"  empty: {r}")
check("empty handled", lambda: r['length'] == 0, "no crash")

PAGES = {
    'https://hilarious-malasada-977b46.netlify.app/login': {
        'ok': True,
        'final_url': 'https://hilarious-malasada-977b46.netlify.app/login',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>Login</title></head><body><input type="password" name="pw"></body></html>',
    },
    'https://myproject.github.io/login': {
        'ok': True,
        'final_url': 'https://myproject.github.io/login',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>My Project</title></head><body><input type="password" name="pw"></body></html>',
    },
    'https://paypal-verify.netlify.app/': {
        'ok': True,
        'final_url': 'https://paypal-verify.netlify.app/',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>PayPal Login</title></head><body><form><input type="password"></form></body></html>',
    },
    'https://random-verify.netlify.app/': {
        'ok': True,
        'final_url': 'https://random-verify.netlify.app/',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>PayPal Account</title></head><body><input type="password"></body></html>',
    },
}

def fake_fetch(url):
    if url in PAGES:
        return PAGES[url]
    return {'ok': False, 'error': 'not found', 'final_url': url}

def fake_whois(host):
    return {'status': 'ok', 'age_days': 100, 'age_years': 0.3, 'creation_date': '2020-01-01',
            'is_young_domain': False, 'registrar': 'Test', 'root_domain': 'netlify.app'}

def fake_dns(host):
    return {'status': 'ok', 'has_mx': True, 'mx_records': ['mx.example.com']}

def fake_ssl(host, port=443):
    return {'status': 'valid', 'has_ssl': True, 'issuer': 'Test CA', 'expires_in_days': 90, 'message': 'ok'}

def fake_redirect(url):
    return {'original_url': url, 'final_url': url, 'redirect_count': 0, 'hops': [url], 'is_redirected': False}

def fake_ti(url, official_domains=None):
    return {'status': 'clear', 'hits': [], 'sources_checked': 1, 'message': 'mocked clear'}

def run_eval(url, ml_prob=0.4):
    analyze_page.cache_clear()
    with patch('phishguard.page_analyzer.fetch_page', side_effect=fake_fetch), \
         patch('phishguard.page_analyzer._hash_favicon', return_value=None), \
         patch('phishguard.risk_engine.get_domain_age', side_effect=fake_whois), \
         patch('phishguard.risk_engine.check_dns_mx', side_effect=fake_dns), \
         patch('phishguard.risk_engine.check_ssl_certificate', side_effect=fake_ssl), \
         patch('phishguard.risk_engine.unroll_url_redirects', side_effect=fake_redirect), \
         patch('phishguard.risk_engine.threat_intel_lookup', side_effect=fake_ti):
        return evaluate_url(url, ml_phish_prob=ml_prob)

print("\n=== Test 2: autogen tenant + password → phishing ===")
res = run_eval('https://hilarious-malasada-977b46.netlify.app/login')
print(f"  tier={res['tier']}  score={res['risk_score']}")
print(f"  dangers[:2]: {res['dangers'][:2]}")
check("autogen+password → phishing", lambda: res['tier'] == 'phishing', "should be phishing")

print("\n=== Test 3: clean tenant + password → caution (not phishing) ===")
res = run_eval('https://myproject.github.io/login')
print(f"  tier={res['tier']}  score={res['risk_score']}")
check("clean tenant+password stays caution-or-safe", lambda: res['tier'] in ('safe', 'caution'),
      "should NOT be phishing")

print("\n=== Test 4: brand in tenant + title + password → phishing ===")
res = run_eval('https://paypal-verify.netlify.app/')
print(f"  tier={res['tier']}  score={res['risk_score']}")
check("brand tenant+title → phishing", lambda: res['tier'] == 'phishing', "should be phishing")

print("\n=== Test 5: PayPal title on unrelated shared tenant + password → phishing ===")
res = run_eval('https://random-verify.netlify.app/')
print(f"  tier={res['tier']}  score={res['risk_score']}")
check("brand in title + password on shared → phishing", lambda: res['tier'] == 'phishing',
      "should be phishing")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)