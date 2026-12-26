from dotenv import load_dotenv
load_dotenv()

def _get_urlhaus_key():
    key = os.getenv('URLHAUS_AUTH_KEY', '').strip()
    if key:
        return key
    try:
        import streamlit as st
        return str(st.secrets.get('URLHAUS_AUTH_KEY', '')).strip()
    except Exception:
        return ''

URLHAUS_AUTH_KEY = _get_urlhaus_key()
import os
import time
import requests

URLHAUS_API = 'https://urlhaus-api.abuse.ch/v1/url/'
USER_AGENT = 'PhishGuard/1.0 (student project; abuse.ch)'
URLHAUS_AUTH_KEY = os.getenv('URLHAUS_AUTH_KEY', '') 
_CACHE_TTL = 3600
_cache = {} 

def _cached(key):
    entry = _cache.get(key)
    if entry and time.time() - entry[0] < _CACHE_TTL:
        return entry[1]
    return None

def _cache_set(key, value):
    _cache[key] = (time.time(), value)

OTX_API = 'https://otx.alienvault.com/api/v1/indicators/url/{url}/general'
def _lookup_otx(url, official_domains=None):
    official_domains = official_domains or frozenset()
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or '').lower()
    if official_domains and any(
            host == o or host.endswith('.' + o) for o in official_domains):
        return {'source': 'otx', 'status': 'clear',
                'message': f'Skipped: {host} is a known-official domain'}

    try:
        r = requests.get(
            OTX_API.format(url=url),
            headers={'User-Agent': USER_AGENT},
            timeout=4.0,
        )
        r.raise_for_status()
        data = r.json()
    except requests.exceptions.Timeout:
        return {'source': 'otx', 'status': 'error', 'message': 'timeout'}
    except requests.exceptions.HTTPError as e:
        code = e.response.status_code if e.response is not None else '?'
        if code == 404:
            return {'source': 'otx', 'status': 'clear',
                    'message': 'Not in OTX'}
        return {'source': 'otx', 'status': 'error',
                'message': f'HTTP {code}'}
    except Exception as e:
        return {'source': 'otx', 'status': 'error', 'message': str(e)[:80]}

    pulse_count = int(data.get('pulse_info', {}).get('count', 0) or 0)
    if pulse_count < 2:
        return {'source': 'otx', 'status': 'clear',
                'message': f'Low confidence ({pulse_count} pulse)'}

    pulses = data.get('pulse_info', {}).get('pulses', []) or []
    names = [p.get('name', '?') for p in pulses[:3]]
    tags = []
    for p in pulses[:3]:
        tags.extend(p.get('tags', []) or [])
    tag_str = f", tags: {','.join(tags[:3])}" if tags else ''
    msg = (f"OTX hit: {pulse_count} pulse(s) "
           f"(e.g. {names[0]}{tag_str})")
    return {
        'source': 'otx',
        'status': 'hit',
        'message': msg,
        'details': {
            'pulse_count': pulse_count,
            'sample_pulses': names,
            'tags': tags[:5],
        },
    }
def _lookup_urlhaus(url):
    headers = {'User-Agent': USER_AGENT}
    if URLHAUS_AUTH_KEY:
        headers['Auth-Key'] = URLHAUS_AUTH_KEY

    data = None
    last_error = None
    for attempt in range(2):
        try:
            r = requests.post(
                URLHAUS_API,
                data={'url': url},
                headers=headers,
                timeout=6.0,
            )
            if r.status_code == 429:
                last_error = 'HTTP 429 rate limited'
                if attempt == 0:
                    time.sleep(2.0)
                    continue
                return {'source': 'urlhaus', 'status': 'error', 'message': last_error}
            r.raise_for_status()
            data = r.json()
            break
        except requests.exceptions.Timeout:
            last_error = 'timeout'
            if attempt == 0:
                time.sleep(1.0)
                continue
            return {'source': 'urlhaus', 'status': 'error', 'message': last_error}
        except requests.exceptions.HTTPError as e:
            status = e.response.status_code if e.response is not None else '?'
            last_error = f'HTTP {status}'
            if status in (401, 403):
                return {'source': 'urlhaus', 'status': 'error',
                        'message': f'{last_error} — check URLHAUS_AUTH_KEY'}
            if attempt == 0:
                time.sleep(1.0)
                continue
            return {'source': 'urlhaus', 'status': 'error', 'message': last_error}
        except Exception as e:
            return {'source': 'urlhaus', 'status': 'error', 'message': str(e)[:80]}

    if data is None:
        return {'source': 'urlhaus', 'status': 'error', 'message': last_error or 'failed'}

    qs = data.get('query_status')
    if qs == 'no_results':
        return {'source': 'urlhaus', 'status': 'clear',
                'message': 'Not in URLhaus database'}

    if qs == 'ok':
        threat = data.get('threat', 'unknown')
        url_status = data.get('url_status', '?')
        raw_date = data.get('date_added') or ''
        date_added = raw_date[:10] if raw_date else '?'
        tags = data.get('tags') or []
        tag_str = f", tags: {','.join(tags[:3])}" if tags else ''
        msg = (f"URLhaus hit: {threat} "
               f"(status: {url_status}, added: {date_added}{tag_str})")
        return {
            'source': 'urlhaus',
            'status': 'hit',
            'message': msg,
            'details': {
                'threat': threat,
                'url_status': url_status,
                'date_added': date_added,
                'tags': tags,
            },
        }

    return {'source': 'urlhaus', 'status': 'error',
            'message': f"Unexpected query_status: {qs}"}


def lookup_url(url, official_domains=None):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    norm = url.strip()
    key = f"{norm.lower()}|{'official' if official_domains else 'raw'}"

    cached = _cached(key)
    if cached is not None:
        return cached

    urlhaus_res = _lookup_urlhaus(norm)
    otx_res = _lookup_otx(norm, official_domains=official_domains)
    results = [urlhaus_res, otx_res]

    hits = [r for r in results if r['status'] == 'hit']
    errors = [r for r in results if r['status'] == 'error']

    if hits:
        aggregate = {
            'status': 'hit',
            'hits': hits,
            'sources_checked': len(results),
            'message': '; '.join(h['message'] for h in hits),
        }
    elif urlhaus_res['status'] == 'error':
        aggregate = {
            'status': 'error',
            'hits': [],
            'sources_checked': len(results),
            'message': f"URLhaus failed: {urlhaus_res.get('message', 'unknown')}",
        }
    else:
        extra = f" ({len(errors)} source(s) failed)" if errors else ''
        aggregate = {
            'status': 'clear',
            'hits': [],
            'sources_checked': len(results),
            'message': f"Not found in {len(results)} source(s){extra}",
        }

    if aggregate['status'] != 'error':
        _cache_set(key, aggregate)
    return aggregate