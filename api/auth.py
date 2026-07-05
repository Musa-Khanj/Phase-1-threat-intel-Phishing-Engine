"""
api/auth.py
-----------
Minimal API-key auth so multiple analysts/orgs can share one deployment
without being anonymous to each other. This is intentionally simple --
a real multi-org deployment should put this behind a proper identity
provider (OAuth/OIDC) -- but a flat key list is a reasonable starting
point that's still far better than no auth at all.

Configure via env var:
    THREAT_INTEL_API_KEYS="alice:supersecret1,bob:supersecret2"

Each request must include header:  X-API-Key: supersecret1
"""

import os
from fastapi import Header, HTTPException, status


def _load_keys() -> dict:
    raw = os.environ.get("THREAT_INTEL_API_KEYS", "")
    keys = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        name, key = pair.split(":", 1)
        keys[key.strip()] = name.strip()
    return keys


def require_api_key(x_api_key: str = Header(None)) -> str:
    """
    FastAPI dependency. Returns the analyst/org name associated with the
    key, for attribution on stored findings. Raises 401 if missing/invalid.

    If THREAT_INTEL_API_KEYS is unset entirely, auth is disabled (useful
    for local dev) and requests are attributed to "anonymous" -- a startup
    warning is printed in that case (see api/app.py).
    """
    keys = _load_keys()
    if not keys:
        return "anonymous"
    if not x_api_key or x_api_key not in keys:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid X-API-Key header",
        )
    return keys[x_api_key]
