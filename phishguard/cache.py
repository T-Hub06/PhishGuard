"""
Simple in-process TTL cache for expensive lookups (WHOIS, DNS, SSL, HTTP).

Why this exists:
  - WHOIS lookups take 3-8 seconds each
  - DNS MX queries take 1-3 seconds
  - SSL handshakes take 1-3 seconds
  - Page fetches take 2-5 seconds
  - A scan runs these in parallel = ~10 second floor
  - A tuning/demo loop scans the same URL 5-20 times
  - Caching cuts repeat scans from ~10s to <1s

Design:
  - Per-function cache (each decorated function has its own dict)
  - Configurable TTL: separate for definitive results vs transient errors
  - Key can be customized per function (cache WHOIS/DNS by root domain)
  - Thread-safe (GIL protects dict ops; lock guards eviction)
  - Bounded size (evicts expired entries when full)

Public API:
  @ttl_cache(ttl_success=..., ttl_error=..., key_fn=..., error_fn=...)
  def some_function(...): ...
"""

import functools
import threading
import time


def ttl_cache(ttl_success=3600, ttl_error=300, key_fn=None,
              error_fn=None, maxsize=2000):
    """Decorator: cache function results with TTL.

    Args:
        ttl_success: seconds to cache "definitive" results (default 1 hour)
        ttl_error:   seconds to cache transient errors (default 5 min)
        key_fn:      optional function(args, kwargs) -> hashable cache key
                     default: (args, sorted kwargs)
        error_fn:    optional function(result) -> bool (True means result is
                     a transient error → use ttl_error instead of ttl_success)
        maxsize:     max entries before evicting (default 2000)
    """
    def decorator(func):
        cache = {}
        lock = threading.Lock()

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if key_fn is not None:
                key = key_fn(*args, **kwargs)
            else:
                key = (args, tuple(sorted(kwargs.items())))

            now = time.time()

            with lock:
                entry = cache.get(key)
                if entry is not None:
                    result, expires = entry
                    if now < expires:
                        return result

            result = func(*args, **kwargs)

            ttl = ttl_error if (error_fn and error_fn(result)) else ttl_success

            with lock:
                if len(cache) >= maxsize:
                    expired = [k for k, (_, exp) in cache.items() if now >= exp]
                    for k in expired:
                        del cache[k]
                    if len(cache) >= maxsize:
                        for k in list(cache.keys())[:maxsize // 2]:
                            del cache[k]
                cache[key] = (result, now + ttl)

            return result

        wrapper.cache_clear = cache.clear
        wrapper.cache_size = lambda: len(cache)
        return wrapper
    return decorator