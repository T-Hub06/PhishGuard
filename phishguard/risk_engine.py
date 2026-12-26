from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import re
from .threat_intel import lookup_url as threat_intel_lookup
from .page_analyzer import resolve_and_analyze_page as analyze_page
from .features import _is_shortener, SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS, _is_ip
from .forensics import (
    _extract_domain,
    get_domain_age,
    check_dns_mx,
    check_ssl_certificate,
    detect_typosquatting,
    detect_homoglyphs,
    detect_shared_hosting,
    analyze_tenant_name,
    unroll_url_redirects,
    TARGET_BRANDS,
    OFFICIAL_DOMAINS
)

_POOL = ThreadPoolExecutor(max_workers=8)
_PATH_BRAND_SKIP = {
    'target', 'apple', 'meta', 'wise', 'box', 'square', 'chase',
    'signal', 'steam', 'blockchain', 'crypto', 'ing', 'sap',
    'att', 'sbi', 'jio', 'pnc', 'irs', 'dmv', 'ssa', 'ea', 'mit',
}

_WHOIS_TIMEOUT = {'status': 'error', 'age_days': None, 'message': 'WHOIS lookup timed out'}
_DNS_TIMEOUT = {'status': 'error', 'has_mx': False, 'message': 'DNS lookup timed out'}
_SSL_TIMEOUT = {'status': 'none', 'has_ssl': False, 'issuer': 'None', 'message': 'SSL check timed out'}
_WHOIS_SKIPPED = {'status': 'skipped', 'age_days': None, 'message': 'Shared hosting platform'}
_DNS_SKIPPED = {'status': 'skipped', 'has_mx': False, 'mx_records': []}
_SSL_SKIPPED = {'status': 'skipped', 'has_ssl': False, 'issuer': 'Shared platform', 'message': 'Shared hosting platform certificate'}


def _collect(future, fallback, timeout):
    try:
        return future.result(timeout=timeout)
    except Exception:
        return fallback


def _start_checks(host):
    return {
        'whois': _POOL.submit(get_domain_age, host),
        'dns': _POOL.submit(check_dns_mx, host),
        'ssl': _POOL.submit(check_ssl_certificate, host)
    }

def _invalid_url_result(url, reason="Invalid URL"):
    return {
        'url': url,
        'final_url': url,
        'hostname': '',
        'risk_score': 40.0,
        'verdict': 'Invalid URL',
        'tier': 'caution',
        'color': '#f39c12',
        'icon': '⚠️',
        'summary': f"This URL could not be parsed: {reason}",
        'ml_probability': 0.0,
        'positives': [],
        'cautions': [f'⚠️ {reason}'],
        'dangers': [],
        'whois': {},
        'dns': {},
        'ssl': {},
        'typosquatting': {'is_typosquat': False, 'targeted_brand': None, 'similarity': 0.0, 'severity': 'none', 'message': ''},
        'homoglyphs': {'has_homoglyph': False, 'is_punycode': False, 'message': ''},
        'redirects': {'original_url': url, 'final_url': url, 'redirect_count': 0, 'hops': [url], 'is_redirected': False},
        'is_shortened': False,
        'hosting': {'is_shared_hosting': False, 'platform': None, 'tenant': None},
        'is_shared_hosting': False,
        'threat_intel': {'status': 'error', 'hits': [], 'sources_checked': 0, 'message': ''},
        'page': {'status': 'error', 'final_url': url, 'signals': {}, 'message': ''},
    }

def evaluate_url(url, ml_phish_prob=0.5):
    url = (url or '').strip()
    if not url:
        return _invalid_url_result("", "Empty URL")
    low = url.lower()
    if '://' in low:
        scheme = low.split('://', 1)[0]
        if scheme not in ('http', 'https'):
            return _invalid_url_result(url, f"Unsupported URL scheme: {scheme}://")
    elif re.match(r'^(mailto|tel|javascript|data|file|ftp):', low):
        return _invalid_url_result(url, "Unsupported URL scheme (only http/https are analyzed)")
    if not url.startswith(('http://', 'https://')):
        url_with_scheme = 'https://' + url
    else:
        url_with_scheme = url

    try:
        parsed = urlparse(url_with_scheme)
        hostname = parsed.hostname or ''
    except (ValueError, AttributeError):
        return _invalid_url_result(url, "Malformed URL — could not parse")

    if not hostname:
        return _invalid_url_result(url, "URL has no hostname")

    redirect_future = _POOL.submit(unroll_url_redirects, url_with_scheme)
    ti_future = _POOL.submit(threat_intel_lookup, url_with_scheme, OFFICIAL_DOMAINS)
    page_future = _POOL.submit(analyze_page, url_with_scheme, TARGET_BRANDS)
    early = None if detect_shared_hosting(hostname)['is_shared_hosting'] else _start_checks(hostname)

    redirect_info = _collect(redirect_future, {
        'original_url': url_with_scheme,
        'final_url': url_with_scheme,
        'redirect_count': 0,
        'hops': [url_with_scheme],
        'is_redirected': False,
        'error': 'redirect trace timed out'
    }, 10.0)

    ti_info = _collect(ti_future, {
        'status': 'error',
        'hits': [],
        'sources_checked': 0,
        'message': 'threat-intel lookup timed out',
    }, 6.0)

    page_info = _collect(page_future, {
        'status': 'error',
        'final_url': url_with_scheme,
        'signals': {},
        'message': 'page analysis timed out',
    }, 8.0)

    http_final = redirect_info.get('final_url', url_with_scheme)
    page_final = None
    if page_info.get('status') == 'ok':
        page_final = page_info.get('final_url')
    final_url = page_final or http_final or url_with_scheme
    final_hostname = urlparse(final_url).hostname or hostname
    hosting_info = detect_shared_hosting(final_hostname)
    is_shared = hosting_info['is_shared_hosting']
    is_official_root = (
        _extract_domain(final_hostname)[1] in OFFICIAL_DOMAINS
        or _extract_domain(hostname)[1] in OFFICIAL_DOMAINS
    )
    tenant_analysis = analyze_tenant_name(hosting_info.get('tenant') or '')

    ti_final_future = None
    if final_url and final_url.lower() != url_with_scheme.lower():
        if _extract_domain(final_hostname)[1] != _extract_domain(hostname)[1]:
            ti_final_future = _POOL.submit(threat_intel_lookup, final_url, OFFICIAL_DOMAINS)

    if is_shared:
        whois_info, dns_info, ssl_info = _WHOIS_SKIPPED, _DNS_SKIPPED, _SSL_SKIPPED
    else:
        same_root = _extract_domain(final_hostname)[1] == _extract_domain(hostname)[1]
        same_host = final_hostname == hostname
        if early is not None and same_root:
            whois_future, dns_future = early['whois'], early['dns']
        else:
            whois_future = _POOL.submit(get_domain_age, final_hostname)
            dns_future = _POOL.submit(check_dns_mx, final_hostname)
        if early is not None and same_host:
            ssl_future = early['ssl']
        else:
            ssl_future = _POOL.submit(check_ssl_certificate, final_hostname)
        whois_info = _collect(whois_future, _WHOIS_TIMEOUT, 10.0)
        dns_info = _collect(dns_future, _DNS_TIMEOUT, 6.0)
        ssl_info = _collect(ssl_future, _SSL_TIMEOUT, 6.0)

    if ti_final_future is not None:
        ti_final_info = _collect(ti_final_future, {
            'status': 'error',
            'hits': [],
            'sources_checked': 0,
            'message': 'threat-intel lookup timed out',
        }, 6.0)
        if ti_final_info.get('status') == 'hit' and ti_info.get('status') == 'hit':
            hits = list(ti_info.get('hits') or []) + list(ti_final_info.get('hits') or [])
            ti_info = {
                'status': 'hit',
                'hits': hits,
                'sources_checked': max(ti_info.get('sources_checked', 0), ti_final_info.get('sources_checked', 0)),
                'message': '; '.join(h['message'] for h in hits),
            }
        elif ti_final_info.get('status') == 'hit':
            ti_info = ti_final_info
        elif ti_info.get('status') != 'hit' and ti_final_info.get('status') == 'clear':
            ti_info = ti_final_info

    typo_info = detect_typosquatting(final_hostname)
    homo_info = detect_homoglyphs(final_url)

    score = 0.0 if is_official_root else ml_phish_prob * 40.0
    positives = []
    cautions = []
    dangers = []

    ti_hits = ti_info.get('hits') or []
    urlhaus_hit = any(h.get('source') == 'urlhaus' for h in ti_hits)
    otx_hit = any(h.get('source') == 'otx' for h in ti_hits)

    if ti_info.get('status') == 'hit' and urlhaus_hit:
        score += 70.0
        dangers.append(f"🚨 {ti_info['message']}")
    elif ti_info.get('status') == 'hit' and otx_hit:
        if is_official_root:
            positives.append("ℹ️ OTX pulse mentions this official domain (ignored)")
        else:
            score += 25.0
            dangers.append(f"🚨 {ti_info['message']}")
    elif ti_info.get('status') == 'clear':
        positives.append(
            f"✅ Not listed in {ti_info.get('sources_checked', 1)} live threat-intel source(s)"
        )
    if typo_info['is_typosquat']:
        if typo_info.get('severity') == 'medium':
            score += 18.0
            cautions.append(f"⚠️ {typo_info['message']}")
        else:
            score += 35.0
            dangers.append(f"🚨 {typo_info['message']}")
    else:
        positives.append("✅ No brand typosquatting detected")

    if homo_info['has_homoglyph']:
        score += 35.0
        dangers.append(f"🚨 {homo_info['message']}")
    else:
        positives.append("✅ Standard ASCII character set (no Punycode/Homoglyph spoofing)")

    if any(final_hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 8.0
        cautions.append(
            f"⚠️ Suspicious top-level domain "
            f"({final_hostname.rsplit('.', 1)[-1]})"
        )

    path = parsed.path or ''
    query = parsed.query or ''
    authority = url_with_scheme.split('://', 1)[-1].split('/', 1)[0]

    if '@' in authority:
        score += 20.0
        dangers.append("🚨 '@' symbol in URL authority (credential obfuscation)")

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443, 8080, 8443):
        score += 8.0
        cautions.append(f"⚠️ Non-standard port {port}")

    path_depth = len([p for p in path.split('/') if p])
    if path_depth >= 4:
        score += 5.0
        cautions.append(f"⚠️ Deep URL path ({path_depth} segments)")
    path_lower = path.lower()
    dangerous_ext = None
    for ext in ('.exe', '.msi', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.jar', '.apk', '.bin', '.sh', '.dll', '.hta', '.pif'):
        if path_lower.endswith(ext) or (ext + '?') in path_lower:
            dangerous_ext = ext
            break
    if dangerous_ext:
        score += 25.0
        dangers.append(f"🚨 URL path ends with executable file extension ({dangerous_ext})")

    path_query = (path + '?' + query).lower()
    host_tokens = set(re.split(r'[-_.]', hostname.lower())) | \
                  set(re.split(r'[-_.]', final_hostname.lower()))
    path_tokens = {t for t in re.split(r'[/_\-\.=&?%]', path_query) if len(t) >= 4}

    brand_in_path = None
    for brand in TARGET_BRANDS:
        if brand in _PATH_BRAND_SKIP:
            continue
        if brand in path_tokens and brand not in host_tokens:
            brand_in_path = brand
            break

    if brand_in_path:
        score += 20.0
        cautions.append(
            f"⚠️ Brand '{brand_in_path.upper()}' referenced in path/query "
            f"but domain is unrelated"
        )

    if _is_ip(final_hostname):
        score += 20.0
        dangers.append(f"🚨 URL uses raw IP address ({final_hostname}) instead of a domain name")
    age_days = whois_info.get('age_days')

    if is_shared:
        score += 10.0
        cautions.append(
            f"⚠️ Hosted on a shared platform ({hosting_info['platform']}): "
            f"the platform's domain age, email setup and SSL certificate "
            f"say nothing about this page"
        )

        tenant = (hosting_info.get('tenant') or '').lower()
        tenant_tokens = {t for t in re.split(r'[-_.]', tenant) if t}

        for brand in TARGET_BRANDS:
            if brand in tenant_tokens:
                score += 25.0
                dangers.append(
                    f"🚨 Shared-hosting tenant '{tenant}' impersonates "
                    f"brand {brand.upper()}"
                )
                break
        else:
            if any(kw in tenant for kw in SUSPICIOUS_KEYWORDS):
                score += 10.0
                cautions.append(
                    f"⚠️ Shared-hosting tenant '{tenant}' contains a "
                    f"suspicious keyword"
                )

        if tenant_analysis['is_autogen']:
            score += 12.0
            cautions.append(
                f"⚠️ Tenant name '{tenant}' matches an auto-generated platform pattern"
            )
        if tenant_analysis['is_random']:
            score += 8.0
            cautions.append(
                f"⚠️ Tenant name '{tenant}' appears randomly generated"
            )
    else:
        if age_days is not None:
            if age_days < 14:
                score += 25.0
                dangers.append(f"🚨 Zero-Day Domain: Registered only {age_days} days ago ({whois_info.get('creation_date')})")
            elif age_days < 45:
                score += 15.0
                cautions.append(f"⚠️ Newly registered domain: {age_days} days old")
            elif age_days > 365:
                score -= 15.0
                positives.append(f"✅ Established domain ({whois_info.get('age_years')} years old, registered {whois_info.get('creation_date')})")
        else:
            cautions.append("⚠️ Domain age could not be verified via public WHOIS")

        if dns_info.get('has_mx'):
            score -= 5.0
            positives.append(f"✅ Active business email infrastructure (MX: {', '.join(dns_info.get('mx_records', [])[:2])})")
        elif dns_info.get('status') == 'none':
            score += 10.0
            cautions.append("⚠️ No Mail Exchange (MX) DNS records configured (often characteristic of throwaway domains)")

    final_scheme = urlparse(final_url).scheme or parsed.scheme

    if parsed.scheme == 'https' and final_scheme == 'http':
        score += 10.0
        cautions.append("⚠️ HTTPS URL redirects to plain HTTP (encryption downgrade)")

    if final_scheme == 'http':
        score += 10.0
        cautions.append("⚠️ Plain HTTP connection (no SSL encryption)")
    elif ssl_info.get('has_ssl'):
        score -= 5.0
        positives.append(f"✅ Trusted SSL Certificate issued by {ssl_info.get('issuer')} (expires in {ssl_info.get('expires_in_days', '?')} days)")
    elif is_shared:
        pass
    else:
        score += 15.0
        dangers.append(f"🚨 Invalid or untrusted SSL certificate ({ssl_info.get('message')})")

    ps = page_info.get('signals') or {}
    page_ok = page_info.get('status') == 'ok'

    if page_ok:
        entry_ps = page_info.get('entry_signals') or {}
        entry_page_url = page_info.get('entry_final_url') or url_with_scheme
        entry_page_host = (urlparse(entry_page_url).hostname or '').lower()
        if entry_ps.get('meta_refresh_url'):
            rh = (urlparse(entry_ps['meta_refresh_url']).hostname or '').lower()
            if rh and rh != entry_page_host:
                score += 8.0
                cautions.append(
                    f"⚠️ Meta-refresh redirects to a different host: {rh}"
                )
        if entry_ps.get('js_redirect_url'):
            jh = (urlparse(entry_ps['js_redirect_url']).hostname or '').lower()
            if jh and jh != entry_page_host:
                score += 10.0
                cautions.append(
                    f"⚠️ JavaScript redirect to a different host: {jh}"
                )
        redirect_chain = page_info.get('redirect_chain') or []
        if len(redirect_chain) > 1:
            score += 8.0
            cautions.append(
                f"⚠️ Multiple page-level redirects detected ({len(redirect_chain)} hops)"
            )

        if ps.get('has_password_input'):
            if is_shared:
                shared_boost = 15.0
                if tenant_analysis.get('is_autogen') or tenant_analysis.get('is_random'):
                    shared_boost = 25.0
                score += shared_boost
                dangers.append(
                    "🚨 Password input on shared-hosting page "
                    "(common credential-phishing pattern)"
                )
            elif typo_info.get('is_typosquat') or homo_info.get('has_homoglyph'):
                score += 10.0
                dangers.append(
                    "🚨 Password input on suspected brand-spoof page"
                )
            elif age_days is not None and age_days < 45:
                score += 8.0
                cautions.append("⚠️ Password input on a recently registered domain")

        if ps.get('cross_origin_form'):
            hosts = ps['cross_origin_form'][:2]
            if typo_info.get('is_typosquat') or is_shared:
                score += 15.0
                dangers.append(
                    f"🚨 Login form submits to external origin: {', '.join(hosts)}"
                )
            else:
                cautions.append(
                    f"⚠️ Form submits to external origin: {', '.join(hosts)}"
                )

        if ps.get('hidden_external_iframes'):
            score += 8.0
            cautions.append(
                f"⚠️ Hidden iframe loads from {ps['hidden_external_iframes'][0]}"
            )

        if ps.get('brand_in_title'):
            if not typo_info.get('is_typosquat') and not homo_info.get('has_homoglyph'):
                if is_shared:
                    score += 25.0
                    dangers.append(
                        f"🚨 Page title references brand '{ps['brand_in_title']}' on shared hosting"
                    )
                else:
                    score += 8.0
                    cautions.append(
                        f"⚠️ Page title references brand '{ps['brand_in_title']}' "
                        f"but domain does not match"
                    )

        if ps.get('suspicious_js'):
            score += 6.0
            cautions.append("⚠️ Obfuscated inline JavaScript detected (eval + base64)")

        if ps.get('meta_refresh_url'):
            refresh_host = (urlparse(ps['meta_refresh_url']).hostname or '').lower()
            if refresh_host and refresh_host != final_hostname:
                score += 8.0
                cautions.append(
                    f"⚠️ Meta-refresh redirects to a different host: {refresh_host}"
                )

        if ps.get('favicon_match') and not is_official_root:
            fav_brand = ps['favicon_match']
            if typo_info.get('is_typosquat') or homo_info.get('has_homoglyph') or is_shared:
                score += 35.0
                dangers.append(
                    f"🚨 Favicon matches {fav_brand} on a brand-impersonating page"
                )
            else:
                score += 35.0
                dangers.append(
                    f"🚨 Favicon matches {fav_brand} on an unrelated domain"
                )

    if redirect_info.get('redirect_count', 0) > 1:
        score += 10.0
        cautions.append(f"⚠️ Multiple redirect hops detected ({redirect_info.get('redirect_count')} hops)")

    is_shortened = _is_shortener(hostname.lower())
    if is_shortened:
        score += 20.0
        cautions.append(f"⚠️ URL shortener detected ({hostname}) - the real destination is hidden behind the short link")
        resolved = False
        if redirect_info.get('is_redirected') and not redirect_info.get('error'):
            resolved = True
        if page_info.get('status') == 'ok' and final_url.lower() != url_with_scheme.lower():
            resolved = True
        if not resolved:
            score += 10.0
            cautions.append("⚠️ Shortened link could not be resolved to a destination")
        else:
            cautions.append(f"🔗 Resolved destination: {final_url}")

    if is_shortened:
        score = max(score, 31.0)

    if typo_info.get('severity') == 'medium':
        score = max(score, 31.0)

    if urlhaus_hit:
        score = max(score, 70.0)

    if (page_info.get('status') == 'ok'
            and (page_info.get('signals') or {}).get('favicon_match')
            and not is_official_root):
        score = max(score, 31.0)

    risk_score = round(max(0.0, min(100.0, score)), 1)

    if risk_score <= 30.0:
        verdict = "Low Risk (Safe)"
        tier = "safe"
        color = "#2ecc71"
        icon = "🟢"
        if age_days is not None and age_days > 365:
            summary = "This URL appears clean and legitimate with established domain credentials."
        else:
            summary = ("No strong phishing indicators were found, but the domain is not "
                       "long-established or its age could not be verified. Stay cautious "
                       "with logins and payments.")
    elif risk_score <= 65.0:
        verdict = "Medium Risk (Caution)"
        tier = "caution"
        color = "#f39c12"
        icon = "🟡"
        summary = "Exercise caution. The domain exhibits unverified or newly registered attributes, but no conclusive brand impersonation."
    else:
        verdict = "High Risk (Phishing)"
        tier = "phishing"
        color = "#e74c3c"
        icon = "🔴"
        summary = "Dangerous URL detected! Multiple critical threat indicators (brand spoofing, zero-day registration, or high lexical anomaly) were identified."

    return {
        'url': url,
        'final_url': final_url,
        'hostname': final_hostname,
        'risk_score': risk_score,
        'verdict': verdict,
        'tier': tier,
        'color': color,
        'icon': icon,
        'summary': summary,
        'ml_probability': round(ml_phish_prob * 100, 1),
        'positives': positives,
        'cautions': cautions,
        'dangers': dangers,
        'whois': whois_info,
        'dns': dns_info,
        'ssl': ssl_info,
        'typosquatting': typo_info,
        'homoglyphs': homo_info,
        'redirects': redirect_info,
        'is_shortened': is_shortened,
        'hosting': hosting_info,
        'is_shared_hosting': is_shared,
        'threat_intel': ti_info,
        'page': page_info
    }