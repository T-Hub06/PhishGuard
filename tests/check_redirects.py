import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishguard.page_analyzer import analyze_page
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

PAGES = {
    'https://entry.example/': {
        'ok': True,
        'final_url': 'https://entry.example/',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><meta http-equiv="refresh" content="0;url=https://target.example/login"></head><body>Redirecting</body></html>',
    },
    'https://target.example/login': {
        'ok': True,
        'final_url': 'https://target.example/login',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>Login</title></head><body><form action="/post"><input type="password" name="p"></form></body></html>',
    },
    'https://js-entry.example/': {
        'ok': True,
        'final_url': 'https://js-entry.example/',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><script>window.location = "https://js-target.example/login";</script></head><body></body></html>',
    },
    'https://js-target.example/login': {
        'ok': True,
        'final_url': 'https://js-target.example/login',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><head><title>Login</title></head><body><input type="password"></body></html>',
    },
    'https://plain.example/': {
        'ok': True,
        'final_url': 'https://plain.example/',
        'status_code': 200,
        'content_type': 'text/html',
        'html': '<html><body>Hello</body></html>',
    },
}

def fake_fetch(url):
    if url in PAGES:
        return PAGES[url]
    return {'ok': False, 'error': 'not found', 'final_url': url}

def fake_whois(host):
    return {
        'status': 'ok',
        'age_days': 100,
        'age_years': 0.3,
        'creation_date': '2020-01-01',
        'is_young_domain': False,
        'registrar': 'Test',
        'root_domain': 'example.com',
    }

def fake_dns(host):
    return {'status': 'ok', 'has_mx': True, 'mx_records': ['mx.example.com']}

def fake_ssl(host, port=443):
    return {'status': 'valid', 'has_ssl': True, 'issuer': 'Test CA', 'expires_in_days': 90, 'message': 'ok'}

def fake_redirect(url):
    return {
        'original_url': url,
        'final_url': url,
        'redirect_count': 0,
        'hops': [url],
        'is_redirected': False,
    }

def fake_ti_clear(url, official_domains=None):
    return {'status': 'clear', 'hits': [], 'sources_checked': 1, 'message': 'mocked clear'}

def fake_ti_target_hit(url, official_domains=None):
    if 'target.example' in url:
        return {
            'status': 'hit',
            'hits': [{'source': 'urlhaus', 'status': 'hit', 'message': 'mocked hit'}],
            'sources_checked': 1,
            'message': 'mocked hit',
        }
    return {'status': 'clear', 'hits': [], 'sources_checked': 1, 'message': 'mocked clear'}

with patch('phishguard.page_analyzer.fetch_page', side_effect=fake_fetch), \
     patch('phishguard.page_analyzer._hash_favicon', return_value=None), \
     patch('phishguard.risk_engine.get_domain_age', side_effect=fake_whois), \
     patch('phishguard.risk_engine.check_dns_mx', side_effect=fake_dns), \
     patch('phishguard.risk_engine.check_ssl_certificate', side_effect=fake_ssl), \
     patch('phishguard.risk_engine.unroll_url_redirects', side_effect=fake_redirect), \
     patch('phishguard.risk_engine.threat_intel_lookup', side_effect=fake_ti_clear):

    analyze_page.cache_clear()

    print("=== Test 1: meta-refresh cross-host redirect ===")
    res = evaluate_url('https://entry.example/', ml_phish_prob=0.1)
    print(f"  final_url={res['final_url']}")
    print(f"  tier={res['tier']} score={res['risk_score']}")
    check("final_url is target", lambda: res['final_url'] == 'https://target.example/login', "should follow meta refresh")
    check("entry meta detected", lambda: (res['page'].get('entry_signals') or {}).get('meta_refresh_url') == 'https://target.example/login', "entry_signals should contain meta_refresh_url")
    check("target password detected", lambda: (res['page'].get('signals') or {}).get('has_password_input') is True, "final page signals should have password input")
    check("meta redirect caution", lambda: any('Meta-refresh redirects to a different host' in c for c in res['cautions']), "should add meta redirect caution")

    print("\n=== Test 2: JS redirect cross-host ===")
    res = evaluate_url('https://js-entry.example/', ml_phish_prob=0.1)
    print(f"  final_url={res['final_url']}")
    print(f"  cautions={res['cautions']}")
    check("final_url is js target", lambda: res['final_url'] == 'https://js-target.example/login', "should follow JS redirect")
    check("entry js detected", lambda: (res['page'].get('entry_signals') or {}).get('js_redirect_url') == 'https://js-target.example/login', "entry_signals should contain js_redirect_url")
    check("js redirect caution", lambda: any('JavaScript redirect to a different host' in c for c in res['cautions']), "should add JS redirect caution")

    print("\n=== Test 3: no redirect ===")
    res = evaluate_url('https://plain.example/', ml_phish_prob=0.1)
    print(f"  final_url={res['final_url']}")
    check("no redirect", lambda: res['final_url'] == 'https://plain.example/', "final_url should be unchanged")
    check("no redirect chain", lambda: res['page'].get('redirect_chain') == [], "redirect_chain should be empty")

print("\n=== Test 4: threat-intel hit on redirect target ===")
with patch('phishguard.page_analyzer.fetch_page', side_effect=fake_fetch), \
     patch('phishguard.page_analyzer._hash_favicon', return_value=None), \
     patch('phishguard.risk_engine.get_domain_age', side_effect=fake_whois), \
     patch('phishguard.risk_engine.check_dns_mx', side_effect=fake_dns), \
     patch('phishguard.risk_engine.check_ssl_certificate', side_effect=fake_ssl), \
     patch('phishguard.risk_engine.unroll_url_redirects', side_effect=fake_redirect), \
     patch('phishguard.risk_engine.threat_intel_lookup', side_effect=fake_ti_target_hit):
    analyze_page.cache_clear()
    res = evaluate_url('https://entry.example/', ml_phish_prob=0.1)
    print(f"  final_url={res['final_url']}")
    print(f"  tier={res['tier']} score={res['risk_score']}")
    check("target ti hit detected", lambda: res['threat_intel'].get('status') == 'hit', "threat_intel should be hit from target")
    check("tier phishing", lambda: res['tier'] == 'phishing', "ti hit floor should force phishing")

print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURE(S)'}")
raise SystemExit(0 if fails == 0 else 1)