# Tests & Regression Checks

These are standalone regression scripts (not pytest suites). Run each from the project root.

## Quick run — all unit/integration checks

```powershell
python tests/check_threat_intel.py
python tests/check_favicon.py
python tests/check_shared_hosting.py
python tests/check_page_analysis.py
python tests/check_caching.py
python tests/check_redirects.py
python tests/check_input_resilience.py