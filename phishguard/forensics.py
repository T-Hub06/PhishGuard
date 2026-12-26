import datetime
import difflib
import io
import os
import re
import math
from collections import Counter
import socket
import ssl
import time
import urllib.request
from urllib.parse import urlparse
import cv2
import numpy as np
from PIL import Image
import requests
from .cache import ttl_cache

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


TARGET_BRANDS = [
    'google', 'microsoft', 'apple', 'amazon', 'meta', 'facebook', 'instagram',
    'whatsapp', 'twitter', 'linkedin', 'github', 'gitlab', 'bitbucket', 'dropbox',
    'adobe', 'spotify', 'netflix', 'youtube', 'reddit', 'twitch', 'discord', 'slack',
    'zoom', 'telegram', 'signal', 'tiktok', 'snapchat', 'pinterest', 'tumblr',
    'wordpress', 'shopify', 'squarespace', 'wix', 'godaddy', 'namecheap',
    'cloudflare', 'digitalocean', 'linode', 'heroku', 'vercel', 'netlify',
    'salesforce', 'oracle', 'ibm', 'sap', 'vmware', 'citrix', 'atlassian',
    'jira', 'confluence', 'notion', 'trello', 'asana', 'airtable', 'figma',
    'canva', 'miro', 'monday', 'clickup', 'box',
    'paypal', 'venmo', 'cashapp', 'zelle', 'stripe', 'square', 'wise',
    'revolut', 'monzo', 'chime', 'robinhood', 'sofi', 'plaid', 'adyen',
    'klarna', 'afterpay', 'affirm', 'razorpay', 'payu', 'payoneer',
    'coinbase', 'binance', 'kraken', 'metamask', 'trustwallet', 'ledger',
    'trezor', 'uphold', 'gemini', 'kucoin', 'bybit', 'bitfinex', 'bitstamp',
    'blockchain', 'etherscan', 'opensea', 'rarible', 'uniswap', 'exodus',
    'electrum', 'bitpay', 'crypto',
    'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'usbank', 'pnc',
    'capitalone', 'hsbc', 'barclays', 'natwest', 'lloyds', 'santander',
    'bradesco', 'itau', 'nubank', 'bbva', 'ing', 'deutschebank',
    'sbi', 'hdfc', 'icici', 'axisbank', 'kotak', 'yesbank', 'pnb',
    'canarabank', 'indusind', 'federalbank', 'idfc', 'paytm', 'phonepe',
    'googlepay', 'amazonpay', 'mobikwik', 'freecharge', 'bhim',
    'walmart', 'target', 'bestbuy', 'costco', 'homedepot', 'lowes', 'ikea',
    'alibaba', 'aliexpress', 'taobao', 'lazada', 'shopee', 'flipkart',
    'myntra', 'ebay', 'etsy', 'wish', 'temu', 'shein', 'rakuten', 'mercari',
    'allegro', 'olx', 'craigslist',
    'booking', 'airbnb', 'expedia', 'tripadvisor', 'kayak', 'uber', 'lyft',
    'doordash', 'grubhub', 'swiggy', 'zomato', 'makemytrip', 'irctc',
    'comcast', 'xfinity', 'att', 'verizon', 'tmobile', 'sprint', 'vodafone',
    'airtel', 'jio', 'bsnl',
    'steam', 'epicgames', 'roblox', 'minecraft', 'playstation', 'xbox',
    'nintendo', 'blizzard', 'riotgames', 'valorant', 'fortnite',
    'gmail', 'outlook', 'yahoo', 'protonmail', 'mailchimp', 'sendgrid',
    'mailgun', 'constantcontact', 'docusign', 'hellosign',
    'nordvpn', 'expressvpn', 'surfshark', 'cyberghost', 'mcafee', 'norton',
    'avast', 'avg', 'kaspersky', 'bitdefender', 'malwarebytes', 'lastpass',
    '1password', 'dashlane', 'bitwarden',
    'irs', 'uscis', 'hmrc', 'dmv', 'ssa', 'passport', 'aadhaar', 'uidai',
    'incometax',
    'harvard', 'mit', 'stanford', 'oxford', 'cambridge',
]

OFFICIAL_DOMAINS = {
    'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com',
    'office365.com', 'outlook.com', 'windows.com', 'bing.com', 'msn.com',
    'google.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'gmail.com',
    'apple.com', 'icloud.com', 'amazon.com', 'amazon.in', 'amazon.co.uk',
    'paypal.com', 'paypalobjects.com', 'ebay.com', 'netflix.com',
    'facebook.com', 'instagram.com', 'whatsapp.com', 'twitter.com', 'x.com',
    'linkedin.com', 'github.com', 'githubusercontent.com', 'adobe.com',
    'dropbox.com', 'spotify.com', 'tiktok.com', 'ledger.com', 'electrum.org',
    'bradesco.com.br', 'santander.com', 'santander.com.br', 'allegro.pl',
    'metamask.io', 'trustwallet.com', 'docusign.com', 'fedex.com',
    'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'kotak.com', 'sbi.co.in',
    'onlinesbi.sbi', 'paytm.com', 'phonepe.com', 'flipkart.com',
    'bankofamerica.com', 'chase.com', 'wellsfargo.com', 'citibank.com',
    'barclays.co.uk', 'natwest.com', 'hsbc.com', 'nubank.com.br',
    'mercadolibre.com', 'airtel.in', 'binance.com', 'coinbase.com',
    'telegram.org', 'yahoo.com', 'walmart.com', 'steampowered.com',
    'google.co.uk', 'google.de', 'google.fr', 'google.co.jp', 'google.ca',
    'google.com.au', 'google.co.in', 'google.com.br', 'google.it', 'google.es',
    'amazon.de', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.co.jp',
    'amazon.com.au', 'amazon.ca', 'amazon.com.br', 'amazon.com.mx',
    'microsoftstore.com', 'skype.com', 'teams.microsoft.com',
    'apple.co.uk', 'apple.com.au', 'apple.com.br',
    'stripe.com', 'wise.com', 'revolut.com', 'discord.com', 'discordapp.com',
    'twitch.tv', 'reddit.com', 'pinterest.com', 'snapchat.com', 'signal.org',
    'slack.com', 'zoom.us', 'gitlab.com', 'bitbucket.org', 'atlassian.com',
    'salesforce.com', 'oracle.com', 'ibm.com', 'cloudflare.com',
    'digitalocean.com', 'heroku.com', 'vercel.com', 'netlify.com',
    'github.io', 'gitlab.io', 'notion.so', 'trello.com', 'asana.com',
    'figma.com', 'canva.com', 'shopify.com', 'squarespace.com', 'wix.com',
    'godaddy.com', 'namecheap.com', 'booking.com', 'airbnb.com',
    'expedia.com', 'uber.com', 'lyft.com', 'doordash.com',
    'epicgames.com', 'roblox.com', 'minecraft.net', 'playstation.com',
    'xbox.com', 'nintendo.com', 'ea.com', 'blizzard.com',
    'nordvpn.com', 'expressvpn.com', 'surfshark.com', 'mcafee.com',
    'norton.com', 'avast.com', 'kaspersky.com', 'bitdefender.com',
    'lastpass.com', '1password.com', 'bitwarden.com',
}

KNOWN_MULTI_TENANT_PLATFORMS = {
    'stackexchange.com', 'stackoverflow.com', 'superuser.com', 'serverfault.com',
    'reddit.com', 'medium.com', 'wordpress.com', 'blogspot.com', 'tumblr.com',
    'substack.com', 'notion.site', 'github.io', 'gitlab.io', 'bitbucket.org',
    'herokuapp.com', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com',
    'replit.app', 'pages.dev', 'workers.dev', 'glitch.me', 'onrender.com',
    'wixsite.com', 'weebly.com', 'godaddysites.com', 'squarespace.com',
    'webflow.io', 'ghost.io', 'telegra.ph', 'sites.google.com',
    's3.amazonaws.com', 'cloudfront.net', 'azurewebsites.net',
    'azurestaticapps.net', 'readthedocs.io', 'pythonanywhere.com',
    'myshopify.com', 'ecwid.com', 'gumroad.com', 'mailchi.mp',
    'list-manage.com', 'sendgrid.net', 'etsy.com',
}

_HOSTING_FALLBACK = {
    'github.io', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com',
    'replit.app', 'replit.dev', 'pages.dev', 'workers.dev', 'herokuapp.com',
    'blogspot.com', 'duckdns.org', 'glitch.me', 'onrender.com', 'wixsite.com',
    'weebly.com', 'godaddysites.com',
}

_HOSTING_SUPPLEMENT = {
    'weebly.com', 'weeblysite.com', 'godaddysites.com', 'wordpress.com',
    'webflow.io', 'framer.app', 'framer.website', 'notion.site', 'carrd.co',
    'mystrikingly.com', 'square.site', 'jimdosite.com', 'site123.me',
    'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'infinityfreeapp.com',
    'rf.gd', 'epizy.com', '000webhostapp.com', 'github.dev',
}

_PSL_URL = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PSL_CACHE = os.path.join(_PROJECT_ROOT, "data", "hosting_suffixes_cache.txt")
_PSL_TTL = 7 * 86400
_PSL_PRIVATE_MARKER = '===BEGIN PRIVATE DOMAINS==='


def _read_psl_cache():
    icann, private = set(), set()
    section = None
    with open(_PSL_CACHE, encoding='utf-8') as f:
        for line in f:
            line = line.strip().lower()
            if line == '# icann':
                section = 'icann'
            elif line == '# private':
                section = 'private'
            elif line and not line.startswith('#') and section is not None:
                (icann if section == 'icann' else private).add(line)
    return icann, private


def _fetch_psl_sections():
    """Download the PSL and return (icann_suffixes, private_suffixes)."""
    with urllib.request.urlopen(_PSL_URL, timeout=5) as r:
        text = r.read().decode('utf-8')
    begin_private = text.index(_PSL_PRIVATE_MARKER)
    icann_block = text[:begin_private]
    private_block = text[begin_private + len(_PSL_PRIVATE_MARKER):]

    def _parse(block):
        out = set()
        for line in block.splitlines():
            line = line.strip().lower()
            if not line or line.startswith('//') or line.startswith('!'):
                continue
            out.add(line[2:] if line.startswith('*.') else line)
        return out

    icann, private = _parse(icann_block), _parse(private_block)
    if not icann or not private:
        raise ValueError('empty PSL sections')
    return icann, private


def _load_psl_sections():
    """Return (icann_suffixes, private_suffixes), cached for _PSL_TTL."""
    if os.path.exists(_PSL_CACHE) and time.time() - os.path.getmtime(_PSL_CACHE) < _PSL_TTL:
        try:
            icann, private = _read_psl_cache()
            if icann and private:
                return icann, private | _HOSTING_SUPPLEMENT
        except Exception:
            pass
    try:
        icann, private = _fetch_psl_sections()
        try:
            os.makedirs(os.path.dirname(_PSL_CACHE), exist_ok=True)
            with open(_PSL_CACHE, 'w', encoding='utf-8') as f:
                f.write('# ICANN\n')
                f.write('\n'.join(sorted(icann)))
                f.write('\n# PRIVATE\n')
                f.write('\n'.join(sorted(private)))
        except Exception:
            pass
        return icann, private | _HOSTING_SUPPLEMENT
    except Exception:
        return set(), _HOSTING_FALLBACK | _HOSTING_SUPPLEMENT


_ICANN_SUFFIXES, _PRIVATE_SUFFIXES = _load_psl_sections()
HOSTING_SUFFIXES = _PRIVATE_SUFFIXES

MULTI_LEVEL_SUFFIXES = (
    frozenset(
        s for s in _ICANN_SUFFIXES
        if s.count('.') >= 1 and len(s.rsplit('.', 1)[-1]) == 2
    )
    | frozenset({'bank.in', 'fin.in'})
)

if not MULTI_LEVEL_SUFFIXES:
    MULTI_LEVEL_SUFFIXES = frozenset({
        'co.uk', 'com.au', 'co.jp', 'co.kr', 'com.cn', 'com.hk', 'com.tw',
        'com.sg', 'co.in', 'co.id', 'com.my', 'com.ph', 'com.br', 'com.ar',
        'com.mx', 'co.za', 'com.tr', 'co.il', 'com.sa', 'com.ae', 'com.pl',
        'com.ru', 'com.ua', 'com.ro', 'com.de', 'com.fr', 'com.es', 'com.it',
        'com.pt', 'com.gr', 'com.cz', 'com.hu', 'com.ch', 'com.at', 'com.be',
        'com.nl', 'com.fi', 'com.se', 'com.no', 'com.dk',
    })

def _load_tranco_safe_domains(top_n=10000):
    path = os.path.join(_PROJECT_ROOT, 'data', 'tranco.csv')
    if not os.path.exists(path):
        return set()
    safe = set()
    try:
        with open(path, encoding='utf-8') as f:
            for i, line in enumerate(f):
                if i >= top_n:
                    break
                parts = line.strip().split(',')
                if len(parts) >= 2:
                    d = parts[1].strip().lower()
                    if d:
                        safe.add(d)
    except Exception:
        pass
    return safe

_TRANCO_SAFE = _load_tranco_safe_domains(10000)
OFFICIAL_DOMAINS = (
    set(OFFICIAL_DOMAINS)
    | _TRANCO_SAFE
    | {'mozilla.org', 'khanacademy.org', 'icici.bank.in', 'hdfcbank.bank.in', 'sbi.bank.in'}
) - HOSTING_SUFFIXES - KNOWN_MULTI_TENANT_PLATFORMS

HOMOGLYPH_MAP = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
    '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
    '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h',
    '\u051b': 'q', '\u051d': 'w', '\u044c': 'b',
    '\u03bf': 'o', '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i',
    '\u03ba': 'k', '\u03bd': 'v', '\u03c1': 'p', '\u03c4': 't',
    '\u03c5': 'u', '\u03c7': 'x',
    '\u0251': 'a', '\u00df': 'b', '\u0237': 'j', '\u0131': 'i',
    '\u029f': 'l', '\u1d0f': 'o', '\u1d1c': 'u', '\u1d20': 'v',
    '\u1d21': 'w', '\u028f': 'y', '\u0280': 'r', '\u0274': 'n',
    '\u1d0d': 'm', '\u1d0b': 'k',
}

def _extract_domain(hostname):
    host = hostname.lower().strip('.')
    parts = host.split('.')
    if len(parts) < 2:
        return host, host

    for i in range(1, len(parts)):
        suffix = '.'.join(parts[i:])
        if suffix in MULTI_LEVEL_SUFFIXES:
            return parts[i - 1], '.'.join(parts[i - 1:])

    return parts[-2], '.'.join(parts[-2:])

def detect_shared_hosting(hostname):
    parts = hostname.lower().strip('.').split('.')
    for i in range(1, len(parts)):
        suffix = '.'.join(parts[i:])
        if suffix in HOSTING_SUFFIXES:
            return {
                'is_shared_hosting': True,
                'platform': suffix,
                'tenant': '.'.join(parts[:i]),
            }
    return {'is_shared_hosting': False, 'platform': None, 'tenant': None}

def analyze_tenant_name(tenant):
    t = (tenant or '').lower().strip()
    if not t:
        return {
            'entropy': 0.0,
            'length': 0,
            'hyphen_count': 0,
            'digit_count': 0,
            'is_autogen': False,
            'is_random': False,
        }

    tokens = [tok for tok in re.split(r'[-_]', t) if tok]
    hyphen_count = max(0, len(tokens) - 1)

    all_chars = ''.join(tokens)
    length = len(all_chars)
    digit_count = sum(c.isdigit() for c in all_chars)

    if length > 0:
        counts = Counter(all_chars)
        entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    else:
        entropy = 0.0

    is_autogen = False
    if len(tokens) >= 3 and re.match(r'^[a-f0-9]{4,12}$', tokens[-1]):
        is_autogen = True
    elif len(tokens) >= 2 and re.match(r'^[a-f0-9]{6,12}$', tokens[-1]):
        is_autogen = True

    is_random = (length >= 10 and entropy >= 3.5)

    return {
        'entropy': round(entropy, 2),
        'length': length,
        'hyphen_count': hyphen_count,
        'digit_count': digit_count,
        'is_autogen': is_autogen,
        'is_random': is_random,
    }
@ttl_cache(
    ttl_success=21600,
    ttl_error=300,  
    key_fn=lambda hostname, *a, **k: _extract_domain(hostname)[1],
    error_fn=lambda r: r.get('status') in ('error', 'unavailable'),
)
def get_domain_age(hostname):
    if not WHOIS_AVAILABLE:
        return {'status': 'unavailable', 'age_days': None,
                'message': 'whois library not installed'}

    _, root_domain = _extract_domain(hostname)
    try:
        w = whois.whois(root_domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if not creation_date:
            return {'status': 'unknown', 'age_days': None,
                    'message': 'No creation date in registry'}
        if hasattr(creation_date, 'tzinfo') and creation_date.tzinfo is not None:
            creation_date = creation_date.replace(tzinfo=None)

        now = datetime.datetime.now()
        age_days = (now - creation_date).days
        is_young = age_days < 30

        return {
            'status': 'ok',
            'creation_date': creation_date.strftime('%Y-%m-%d'),
            'age_days': max(0, age_days),
            'age_years': round(max(0, age_days) / 365.25, 1),
            'is_young_domain': is_young,
            'registrar': str(w.registrar) if w.registrar else 'Unknown',
            'root_domain': root_domain,
        }
    except Exception as e:
        return {'status': 'error', 'age_days': None,
                'message': f'WHOIS query failed or private ({str(e)[:50]})'}

@ttl_cache(
    ttl_success=21600,
    ttl_error=300,
    key_fn=lambda hostname, *a, **k: _extract_domain(hostname)[1],
    error_fn=lambda r: r.get('status') in ('error', 'unavailable'),
)
def check_dns_mx(hostname):
    if not DNS_AVAILABLE:
        return {'status': 'unavailable', 'has_mx': False,
                'message': 'dnspython not installed'}

    _, root_domain = _extract_domain(hostname)
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 2.5
        resolver.timeout = 2.0
        records = resolver.resolve(root_domain, 'MX')
        mx_list = [str(r.exchange).rstrip('.') for r in records]
        return {
            'status': 'ok',
            'has_mx': len(mx_list) > 0,
            'mx_records': mx_list[:3],
        }
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return {'status': 'none', 'has_mx': False, 'mx_records': []}
    except Exception as e:
        return {'status': 'error', 'has_mx': False, 'message': str(e)[:50]}

@ttl_cache(
    ttl_success=21600,
    ttl_error=300,
    key_fn=lambda hostname, port=443, *a, **k: (hostname.lower(), port),
    error_fn=lambda r: r.get('status') in ('error', 'none'),
)
def check_ssl_certificate(hostname, port=443):
    try:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get('notAfter')
                issuer = dict(x[0] for x in cert.get('issuer', []))
                common_name = issuer.get('commonName', 'Unknown Authority')
                org = issuer.get('organizationName', common_name)

                expires_dt = None
                expires_in_days = None
                if not_after:
                    expires_dt = datetime.datetime.strptime(
                        not_after, '%b %d %H:%M:%S %Y %Z')
                    expires_in_days = (expires_dt - datetime.datetime.utcnow()).days

                return {
                    'status': 'valid',
                    'has_ssl': True,
                    'issuer': org,
                    'expires_in_days': expires_in_days,
                    'message': 'Trusted SSL Certificate',
                }
    except ssl.SSLCertVerificationError as e:
        return {'status': 'invalid', 'has_ssl': False, 'issuer': 'Untrusted',
                'message': f'Invalid/Self-signed SSL: {str(e)[:40]}'}
    except Exception as e:
        return {'status': 'none', 'has_ssl': False, 'issuer': 'None',
                'message': f'No SSL on port 443 ({str(e)[:40]})'}

@ttl_cache(
    ttl_success=3600,   
    ttl_error=300,
    error_fn=lambda r: 'error' in r and bool(r.get('error')),
)
def unroll_url_redirects(url):
    url = url.strip()
    target = 'http://' + url if not url.startswith(('http://', 'https://')) else url

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                      'AppleWebKit/537.36 (KHTML, like Gecko) '
                      'Chrome/120.0.0.0 Safari/537.36'
    }

    try:
        response = requests.get(target, allow_redirects=True, timeout=4.0,
                                headers=headers, stream=True)
        history = [resp.url for resp in response.history]
        final_url = response.url
        response.close()

        return {
            'original_url': target,
            'final_url': final_url,
            'redirect_count': len(history),
            'hops': history + [final_url] if history else [final_url],
            'is_redirected': len(history) > 0,
        }
    except Exception as e:
        return {
            'original_url': target,
            'final_url': target,
            'redirect_count': 0,
            'hops': [target],
            'is_redirected': False,
            'error': str(e)[:60],
        }


def levenshtein_distance(s1, s2):
    """Compute Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def detect_typosquatting(hostname):
    core_name, root_domain = _extract_domain(hostname)
    if root_domain in HOSTING_SUFFIXES:
        return {
            'is_typosquat': False,
            'targeted_brand': None,
            'similarity': 0.0,
            'severity': 'none',
            'message': 'Shared hosting platform (tenant checked separately)',
        }
    clean_core = re.sub(r'[^a-zA-Z0-9]', '', core_name)

    if root_domain in OFFICIAL_DOMAINS:
        return {
            'is_typosquat': False, 'targeted_brand': None,
            'similarity': 1.0, 'severity': 'none',
            'message': 'Official brand domain',
        }

    if clean_core in TARGET_BRANDS and root_domain.endswith(
            ('.com', '.org', '.net', '.in', '.co.in', '.gov.in')):
        return {
            'is_typosquat': False, 'targeted_brand': None,
            'similarity': 1.0, 'severity': 'none',
            'message': 'Official root brand domain',
        }

    host_lower = hostname.lower()
    subdomain = ''
    if host_lower.endswith('.' + root_domain):
        subdomain = host_lower[:-(len(root_domain) + 1)]

    if subdomain and root_domain not in KNOWN_MULTI_TENANT_PLATFORMS:
        sub_tokens = [t for t in re.split(r'[-_.]', subdomain) if t]
        for brand in TARGET_BRANDS:
            if brand in sub_tokens:
                return {
                    'is_typosquat': True,
                    'targeted_brand': brand.upper(),
                    'similarity': 0.85,
                    'severity': 'medium',
                    'message': (
                        f'Brand "{brand.upper()}" impersonated as a '
                        f'subdomain of unrelated domain "{root_domain}"'
                    ),
                }

    tokens = [t for t in re.split(r'[-_.]', host_lower) if t]
    tokens.append(clean_core)

    for brand in TARGET_BRANDS:
        if ((brand in core_name and core_name != brand)
                or (f"{brand}-" in host_lower)
                or (f"-{brand}" in host_lower)):
            return {
                'is_typosquat': True,
                'targeted_brand': brand.upper(),
                'similarity': 0.95,
                'severity': 'high',
                'message': (
                    f'Brand Keyword Affixation detected '
                    f'(mimicking {brand.upper()})'
                ),
            }
        for token in set(tokens):
            clean_tok = re.sub(r'[^a-zA-Z0-9]', '', token)
            if not clean_tok or len(clean_tok) < 3:
                continue

            dist = levenshtein_distance(clean_tok, brand)
            ratio = difflib.SequenceMatcher(None, clean_tok, brand).ratio()

            if ((dist == 1 and len(clean_tok) >= 4 and clean_tok != brand)
                    or (dist == 2 and len(clean_tok) >= 6 and clean_tok != brand)
                    or (ratio >= 0.80 and clean_tok != brand)):
                return {
                    'is_typosquat': True,
                    'targeted_brand': brand.upper(),
                    'similarity': round(ratio, 2),
                    'severity': 'high',
                    'message': (
                        f'Typosquatting detected: "{clean_tok}" is '
                        f'{round(ratio * 100)}% similar to {brand.upper()}'
                    ),
                }

    return {
        'is_typosquat': False, 'targeted_brand': None,
        'similarity': 0.0, 'severity': 'none',
        'message': 'No brand typosquatting detected',
    }


def detect_homoglyphs(url):
    parsed = urlparse(url if url.startswith(('http://', 'https://'))
                      else f'http://{url}')
    hostname = parsed.hostname or ''

    if 'xn--' in hostname.lower():
        try:
            decoded = hostname.encode('ascii').decode('idna')
            return {
                'has_homoglyph': True,
                'is_punycode': True,
                'decoded': decoded,
                'message': f'IDN Punycode attack detected! Decoded domain: "{decoded}"',
            }
        except Exception:
            return {
                'has_homoglyph': True,
                'is_punycode': True,
                'decoded': hostname,
                'message': 'Suspicious encoded Punycode domain detected',
            }

    confusables_found = []
    for char in hostname:
        if char in HOMOGLYPH_MAP:
            confusables_found.append((char, HOMOGLYPH_MAP[char]))

    if confusables_found:
        samples = ', '.join(
            [f"'{c}'->'{HOMOGLYPH_MAP[c]}'" for c, _ in confusables_found[:3]])
        return {
            'has_homoglyph': True,
            'is_punycode': False,
            'confusables': confusables_found,
            'message': f'Cyrillic/Greek Homoglyphs detected ({samples})',
        }

    return {
        'has_homoglyph': False,
        'is_punycode': False,
        'message': 'Clean character set (standard ASCII)',
    }

def _decode_with_any_detector(img):
    detectors = []
    if hasattr(cv2, 'QRCodeDetectorAruco'):
        detectors.append(cv2.QRCodeDetectorAruco())
    detectors.append(cv2.QRCodeDetector())

    for detector in detectors:
        try:
            data, _, _ = detector.detectAndDecode(img)
            if data and data.strip():
                return data.strip()
        except Exception:
            continue
    return None


def decode_qr_image(image_input):
    try:
        if isinstance(image_input, (bytes, bytearray)):
            nparr = np.frombuffer(image_input, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        elif hasattr(image_input, 'read'):
            image_bytes = image_input.read()
            nparr = np.frombuffer(image_bytes, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        elif isinstance(image_input, Image.Image):
            img = cv2.cvtColor(np.array(image_input.convert('RGB')),
                               cv2.COLOR_RGB2BGR)
        elif isinstance(image_input, str):
            img = cv2.imread(image_input)
        else:
            return {'success': False, 'url': None,
                    'error': 'Unsupported image format'}

        if img is None:
            return {'success': False, 'url': None,
                    'error': 'Failed to decode image data'}

        img = np.ascontiguousarray(img, dtype=np.uint8)
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

        variants = [img, gray]
        if max(gray.shape) < 600:
            variants.append(cv2.resize(gray, None, fx=2, fy=2,
                                       interpolation=cv2.INTER_CUBIC))
        thresh = cv2.adaptiveThreshold(
            gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY, 11, 2)
        thresh = np.ascontiguousarray((np.asarray(thresh) > 0).astype(np.uint8) * 255)
        variants.append(thresh)

        for variant in variants:
            url = _decode_with_any_detector(variant)
            if url:
                return {'success': True, 'url': url, 'error': None}

        return {
            'success': False,
            'url': None,
            'error': 'No QR code could be found or decoded in the image',
        }
    except Exception as e:
        return {'success': False, 'url': None,
                'error': f'QR scanning error: {str(e)}'}