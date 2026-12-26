# 🛡️ PhishGuard

**An explainable hybrid phishing and quishing (QR phishing) detector that shows *why* a link is risky, not just a verdict.**

Most detectors only inspect the URL string. PhishGuard combines a machine-learning hostname classifier with live network forensics (WHOIS, DNS, TLS, HTTP redirects), threat intelligence, HTML/form analysis, favicon fingerprinting, and JS/meta-redirect unrolling — returning a 0–100 risk score with a plain-language evidence list.

## Live Demo

https://phishguard-4fsjnu4baeamfbejhm2tw7.streamlit.app/

## Key Features

- **URL & QR (Quishing) scanning** — paste a URL or upload/capture a QR code; OpenCV decodes the payload and runs the full pipeline on the hidden URL.
- **ML lexical baseline** — Random Forest trained on 18 hostname features (length, entropy, digits, hyphens, suspicious keywords/TLDs, IP usage, etc.), with SHAP explanations per scan.
- **Live domain forensics:**
  - WHOIS domain age and registrar
  - DNS MX records (business email infrastructure)
  - TLS/SSL certificate validity and issuer
  - HTTP redirect-chain unrolling (shorteners and cloaked links)
- **Brand impersonation detection:**
  - Typosquatting and affixation against 235+ high-value brands (including subdomain impersonation like `paypal.evil.com`)
  - IDN homoglyph and Punycode spoofing detection
  - Shared-hosting tenant inspection (Netlify, Vercel, GitHub Pages, Replit, Wix, etc.) including auto-generated/random tenant detection
  - Token-based page-title brand mismatch detection
  - SHA-256 favicon fingerprint matching against a generated brand favicon database
- **Threat intelligence:**
  - URLhaus (authenticated API with retry) — high-precision malware/phishing URLs
  - AlienVault OTX — secondary source with official-domain filtering and low-confidence pulse filtering
- **Page content analysis:**
  - Password input fields
  - Cross-origin form submissions
  - Hidden external iframes
  - Obfuscated inline JavaScript (`eval` + base64/unescape patterns)
  - Meta-refresh and static JS redirect unrolling (up to 2 hops, cross-host prioritized)
- **Resilience & performance:**
  - Input validation for malformed URLs, empty input, non-HTTP schemes, and raw IP hostnames
  - In-memory TTL caching for WHOIS/DNS/SSL/redirects/page fetches
  - Official-domain safeguarding: curated list + Tranco top-10k + `.bank.in`/`.fin.in` handling, with `is_official_root` checked on both entry and final hosts
- **Audit & analytics:**
  - SQLite scan ledger
  - Streamlit analytics tab with Plotly charts
  - CSV export, selective row deletion, clear-all history
  - Raw Registry JSON viewer exposing all pipeline details

## Risk Tiers

| Score | Verdict |
|-------|---------|
| 0–30 | 🟢 Low Risk (Safe) |
| 31–65 | 🟡 Medium Risk (Caution) |
| 66–100 | 🔴 High Risk (Phishing) |

## How the Score Works

1. **ML hostname model** contributes up to 40 points (zeroed for known official roots).
2. **Forensic signals** add or subtract points: threat-intel hits, typosquatting severity, homoglyphs, suspicious TLD, raw IP, `@` in authority, non-standard port, deep path, executable extensions, brand-in-path, WHOIS age, MX, SSL, shared-hosting signals, page-content signals, favicon mismatch, redirects, shorteners.
3. **Tier floors** ensure confirmed URLhaus hits (`≥70`), medium-severity subdomain-brand spoofs (`≥31`), and unrelated-domain favicon matches (`≥31`) cannot be erased by established-domain bonuses.
4. **Official-domain logic** prevents false positives on legitimate login pages (`accounts.google.com`, `login.microsoftonline.com`, bank redirects to `.bank.in`, etc.).

The weights are explicit heuristics designed for triage and explainability rather than calibrated probabilities.

## Model

- **Phishing data:** PhishTank (`online-valid.csv`) and OpenPhish feed
- **Legitimate data:** Tranco top 100,000 domains
- **Training setup:** up to 20,000 hostnames per class, grouped 80/20 split by hostname so no domain appears in both train and test
- **Held-out performance:** ~89% accuracy on hostname-only ML
- **Full pipeline benchmark:** **100.00% accuracy, 100.00% precision, 100.00% recall, 0% FP/FN** on the curated 68-URL manual benchmark (`tests/test_metrics.py --skip-heldout --pipeline`), with an average scan time of ~3.6 s (median ~2.1 s with caching)

Tranco contains domains only, so the ML model is trained on bare hostnames (`www.` stripped). The live forensic stages compensate for path, query, content, and infrastructure signals the model cannot see.

## Project Structure

```text
phishing_urldetector/
├── app.py                      # Streamlit entry point
├── phishguard/
│   ├── __init__.py
│   ├── cache.py                # TTL caching decorator
│   ├── favicon_db.py           # Brand favicon hash lookup
│   ├── features.py             # 18 hostname features for ML
│   ├── forensics.py            # WHOIS, DNS, SSL, PSL, typosquat, homoglyph, QR
│   ├── page_analyzer.py        # HTML/form/JS/favicon/redirect analysis
│   ├── risk_engine.py          # Hybrid scoring and verdict engine
│   └── threat_intel.py         # URLhaus + OTX integration
├── scripts/
│   ├── build_favicon_db.py     # One-time favicon DB builder
│   └── train_model.py          # Model training script
├── tests/
│   ├── README.md               # Test runner notes
│   ├── test_metrics.py         # ML + full pipeline benchmark (68 URLs)
│   ├── check_threat_intel.py   # URLhaus + OTX tests
│   ├── check_page_analysis.py  # HTML/form/favicon tests
│   ├── check_caching.py        # TTL cache behavior tests
│   ├── check_favicon.py        # Favicon DB + scoring tests
│   ├── check_redirects.py      # Meta/JS redirect unrolling tests
│   ├── check_shared_hosting.py # Tenant analysis + shared-hosting tests
│   └── check_input_resilience.py # Malformed URL / scheme / IP / typosquat tests
├── assets/
│   └── sample_quish.png
├── data/                       # PSL cache, Tranco/PhishTank data, favicon DB
├── database/                   # SQLite audit ledger
├── model/
│   └── phishing_model.pkl
├── requirements.txt
├── LICENSE
└── README.md
```

## Getting Started

### 1. Clone and install dependencies

```bash
git clone https://github.com/T-Hub06/PhishGuard.git
cd PhishGuard
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure threat-intel key

Create a `.env` file in the project root:

```env
URLHAUS_AUTH_KEY=your_urlhaus_auth_key_here
```

Get a free Auth-Key at https://auth.abuse.ch/. (AlienVault OTX works without a key.)

### 3. Prepare training data and train the model

Download the PhishTank CSV (`online-valid.csv`) and save it as `data/phishtank.csv` (Tranco and OpenPhish are fetched automatically by the training script):

```bash
python scripts/train_model.py
```

This creates `model/phishing_model.pkl`.

### 4. Build the brand favicon database (optional but recommended)

```bash
python scripts/build_favicon_db.py
```

This generates `data/brand_favicons.json`. If skipped, favicon matching degrades gracefully to off.

### 5. Run the Streamlit app

```bash
python -m streamlit run app.py
```

## Verification / Testing

Run all regression suites:

```bash
python tests/check_threat_intel.py
python tests/check_favicon.py
python tests/check_shared_hosting.py
python tests/check_page_analysis.py
python tests/check_caching.py
python tests/check_redirects.py
python tests/check_input_resilience.py
```

Run the full pipeline benchmark:

```bash
python tests/test_metrics.py --skip-heldout --pipeline
```

Expected full-pipeline result on the curated 68-URL set: **100% accuracy / precision / recall / F1, FP=0, FN=0**.

## Tech Stack

Python · Streamlit · scikit-learn · SHAP · pandas · Plotly · OpenCV · BeautifulSoup4 · python-whois · dnspython · requests · python-dotenv · SQLite

## Limitations

- **Hostname-only ML.** The baseline model cannot see paths or query strings; roughly 1 in 6 phishing hostnames are missed by ML alone and are caught by the forensic layers instead.
- **Dataset bias.** Tranco covers only popular sites, so lesser-known legitimate domains may be scored more cautiously.
- **Network dependency.** WHOIS, DNS, SSL, redirects, page fetches, and threat-intel lookups require internet access; rate limits or timeouts can temporarily reduce signal coverage.
- **No headless browser.** Static JS redirects and meta-refreshes are unrolled, but fully JS-rendered challenge pages that require executing arbitrary client-side code are not rendered.
- **"Safe" is not a guarantee.** An aged or newly registered benign-looking domain can still host malicious content.
- **Heuristic scoring weights.** Tuned on the curated benchmark; treat the score as an explainable triage aid rather than a calibrated probability.
- PhishTank and Tranco change daily, so exact ML numbers will vary between downloads.

## License

MIT. See the [LICENSE](LICENSE) file.