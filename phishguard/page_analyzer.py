import hashlib
import re
from urllib.parse import urlparse, urljoin
import requests
from .cache import ttl_cache
from .favicon_db import lookup_favicon

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

USER_AGENT = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
              'AppleWebKit/537.36 (KHTML, like Gecko) '
              'Chrome/120.0.0.0 Safari/537.36')
TIMEOUT = 6.0
MAX_BYTES = 2 * 1024 * 1024

_PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type\s*=\s*["\']?password', re.IGNORECASE)
_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*'
    r'content\s*=\s*["\']?\d+\s*;\s*url\s*=\s*([^"\'>\s]+)',
    re.IGNORECASE)
_JS_LOCATION_RE = re.compile(
    r'(?:window\.)?location(?:\.href)?\s*=\s*[\'"]([^\'"]+)[\'"]',
    re.IGNORECASE)
_SUSPICIOUS_JS_RE = re.compile(r'\beval\s*\(\s*(?:atob|unescape)\s*\(', re.IGNORECASE)

_FAVICON_PATHS = [
    '/favicon.ico',
    '/apple-touch-icon.png',
    '/favicon.png',
    '/apple-touch-icon-precomposed.png',
    '/android-chrome-192x192.png',
    '/favicon.svg',
]

def fetch_page(url):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    try:
        r = requests.get(
            url,
            headers={'User-Agent': USER_AGENT},
            timeout=TIMEOUT,
            stream=True,
            allow_redirects=True,
        )
        r.raise_for_status()
        content = b''
        for chunk in r.iter_content(chunk_size=8192):
            content += chunk
            if len(content) > MAX_BYTES:
                break
        r.close()
        return {
            'ok': True,
            'final_url': r.url,
            'status_code': r.status_code,
            'content_type': r.headers.get('content-type', ''),
            'html': content.decode('utf-8', errors='ignore'),
        }
    except Exception as e:
        return {'ok': False, 'error': str(e)[:100], 'final_url': url}


def _extract_favicon_url(soup, page_url):
    for link in soup.find_all('link'):
        rel = link.get('rel') or []
        if isinstance(rel, str):
            rel = [rel]
        if any('icon' in r.lower() for r in rel):
            href = link.get('href')
            if href:
                return urljoin(page_url, href)
    parsed = urlparse(page_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}/favicon.ico"
    return None


def _hash_favicon(favicon_url):
    if not favicon_url:
        return None
    try:
        r = requests.get(
            favicon_url,
            headers={'User-Agent': USER_AGENT},
            timeout=3.0,
            stream=True,
        )
        if r.status_code != 200:
            r.close()
            return None
        content = b''
        for chunk in r.iter_content(chunk_size=4096):
            content += chunk
            if len(content) > 500_000:
                break
        r.close()
        if len(content) < 100:
            return None
        return hashlib.sha256(content).hexdigest()
    except Exception:
        return None


@ttl_cache(
    ttl_success=900,
    ttl_error=300,
    key_fn=lambda url, *a, **k: url.strip().lower(),
    error_fn=lambda r: r.get('status') == 'error',
)
def analyze_page(url, brands):
    page = fetch_page(url)
    if not page['ok']:
        return {
            'status': 'error',
            'message': page.get('error', 'fetch failed'),
            'final_url': page.get('final_url', url),
            'signals': {},
        }

    ct = page['content_type'].lower()
    if 'html' not in ct and 'xml' not in ct:
        return {
            'status': 'skipped',
            'message': f'Not HTML ({ct[:40]})',
            'final_url': page['final_url'],
            'signals': {},
        }

    html = page['html']
    final_url = page['final_url']
    final_host = (urlparse(final_url).hostname or '').lower()

    signals = {
        'has_password_input': False,
        'cross_origin_form': [],
        'meta_refresh_url': None,
        'js_redirect_url': None,
        'hidden_external_iframes': [],
        'brand_in_title': None,
        'suspicious_js': False,
        'forms_count': 0,
        'page_size': len(html),
        'favicon_hash': None,
        'favicon_match': None,
    }

    if not BS4_AVAILABLE:
        signals['has_password_input'] = bool(_PASSWORD_INPUT_RE.search(html))
        return {
            'status': 'ok',
            'final_url': final_url,
            'signals': signals,
            'message': 'Regex-only (install beautifulsoup4 for full analysis)',
        }

    soup = BeautifulSoup(html, 'html.parser')

    if soup.find('input', attrs={'type': re.compile(r'^password$', re.I)}):
        signals['has_password_input'] = True

    for form in soup.find_all('form'):
        signals['forms_count'] += 1
        action = form.get('action') or ''
        if not action:
            continue
        target = urljoin(final_url, action)
        target_host = (urlparse(target).hostname or '').lower()
        if target_host and target_host != final_host:
            signals['cross_origin_form'].append(target_host)

    m = _META_REFRESH_RE.search(html)
    if m:
        signals['meta_refresh_url'] = urljoin(final_url, m.group(1))

    for script in soup.find_all('script'):
        if script.string and not script.get('src'):
            sm = _JS_LOCATION_RE.search(script.string)
            if sm:
                signals['js_redirect_url'] = urljoin(final_url, sm.group(1))
                break

    for iframe in soup.find_all('iframe'):
        src = iframe.get('src') or ''
        if not src:
            continue
        target = urljoin(final_url, src)
        iframe_host = (urlparse(target).hostname or '').lower()
        if iframe_host and iframe_host != final_host:
            style = (iframe.get('style') or '').lower()
            w = str(iframe.get('width', '')).strip().lower()
            h = str(iframe.get('height', '')).strip().lower()
            hidden = (
                'display:none' in style
                or 'visibility:hidden' in style
                or (w in ('0', '1') and h in ('0', '1'))
            )
            if hidden:
                signals['hidden_external_iframes'].append(iframe_host)

    title_tag = soup.find('title')
    if title_tag and title_tag.string:
        title_l = title_tag.string.lower()
        title_tokens = set(re.split(r'[^a-z0-9]+', title_l))
        for brand in brands:
            if len(brand) < 4:
                continue
            if brand in title_tokens and brand not in final_host:
                signals['brand_in_title'] = brand.upper()
                break

    if _SUSPICIOUS_JS_RE.search(html):
        signals['suspicious_js'] = True

    try:
        fav_candidates = []
        extracted = _extract_favicon_url(soup, final_url)
        if extracted:
            fav_candidates.append(extracted)
        parsed_final = urlparse(final_url)
        if parsed_final.scheme and parsed_final.netloc:
            for p in _FAVICON_PATHS:
                cand = f"{parsed_final.scheme}://{parsed_final.netloc}{p}"
                if cand not in fav_candidates:
                    fav_candidates.append(cand)
        fav_hash = None
        for cand in fav_candidates:
            fav_hash = _hash_favicon(cand)
            if fav_hash:
                break
        signals['favicon_hash'] = fav_hash
        signals['favicon_match'] = lookup_favicon(fav_hash) if fav_hash else None
    except Exception:
        signals['favicon_hash'] = None
        signals['favicon_match'] = None

    return {
        'status': 'ok',
        'final_url': final_url,
        'signals': signals,
        'message': f"Analyzed {signals['page_size']} bytes",
    }


def resolve_and_analyze_page(url, brands, max_hops=2):
    visited = set()
    return _resolve_and_analyze_page(url, brands, max_hops, visited)


def _resolve_and_analyze_page(url, brands, max_hops, visited):
    norm = (url or '').strip()
    if not norm:
        return {
            'status': 'error',
            'final_url': '',
            'signals': {},
            'message': 'empty url',
            'entry_signals': {},
            'redirect_chain': [],
        }
    if norm in visited:
        return {
            'status': 'error',
            'final_url': norm,
            'signals': {},
            'message': 'redirect loop detected',
            'entry_signals': {},
            'redirect_chain': [],
        }
    visited.add(norm)
    result = analyze_page(norm, brands)
    if result.get('status') != 'ok':
        result = dict(result)
        result.setdefault('entry_signals', {})
        result.setdefault('redirect_chain', [])
        return result

    signals = result.get('signals') or {}
    current_final = result.get('final_url') or norm
    current_host = (urlparse(current_final).hostname or '').lower()

    candidates = []
    if signals.get('meta_refresh_url'):
        candidates.append(signals['meta_refresh_url'])
    if signals.get('js_redirect_url'):
        candidates.append(signals['js_redirect_url'])

    chosen = None
    for cand in candidates:
        if not cand:
            continue
        cand_clean = cand.strip()
        if not cand_clean or cand_clean.startswith(('javascript:', '#')):
            continue
        cand_host = (urlparse(cand_clean).hostname or '').lower()
        if cand_host and cand_host != current_host:
            chosen = cand_clean
            break

    if not chosen:
        for cand in candidates:
            if not cand:
                continue
            cand_clean = cand.strip()
            if not cand_clean or cand_clean.startswith(('javascript:', '#')):
                continue
            if cand_clean != current_final:
                chosen = cand_clean
                break

    if chosen and max_hops > 0:
        deeper = _resolve_and_analyze_page(chosen, brands, max_hops - 1, visited)
        if deeper.get('status') == 'ok':
            chain = list(result.get('redirect_chain') or []) + [chosen] + list(deeper.get('redirect_chain') or [])
            merged = dict(deeper)
            merged['redirect_chain'] = chain
            merged['entry_url'] = norm
            merged['entry_final_url'] = current_final
            merged['entry_signals'] = signals
            return merged
        result = dict(result)
        result['redirect_attempt'] = {'target': chosen, 'error': deeper.get('message')}
        result['entry_url'] = norm
        result['entry_final_url'] = current_final
        result['entry_signals'] = signals
        result['redirect_chain'] = []
        return result

    result = dict(result)
    result['redirect_chain'] = []
    result['entry_url'] = norm
    result['entry_final_url'] = current_final
    result['entry_signals'] = signals
    return result