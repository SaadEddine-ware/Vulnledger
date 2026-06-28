from cachetools import TTLCache
from hashlib import sha256

OSV_CACHE_TTL = 43200  # 12 hours
osv_cache = TTLCache(maxsize=2048, ttl=OSV_CACHE_TTL)


def osv_cache_key(name: str, version: str, ecosystem: str) -> str:
    return sha256(f"{name}:{version}:{ecosystem}".encode()).hexdigest()
