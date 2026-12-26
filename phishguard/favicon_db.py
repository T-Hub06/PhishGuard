import json
import os

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DB_PATH = os.path.join(_PROJECT_ROOT, 'data', 'brand_favicons.json')

_db = None


def _load():
    global _db
    if _db is not None:
        return _db
    if not os.path.exists(_DB_PATH):
        _db = {}
        return _db
    try:
        with open(_DB_PATH, encoding='utf-8') as f:
            data = json.load(f)
        entries = data.get('entries') or {}
        _db = {h: brand for h, brand in entries.items() if isinstance(brand, str)}
    except Exception:
        _db = {}
    return _db


def lookup_favicon(favicon_hash):
    if not favicon_hash:
        return None
    return _load().get(favicon_hash)


def reload():
    global _db
    _db = None
    return _load()