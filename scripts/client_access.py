"""Optional Cloudflare Access identity for read-only customer dashboards."""

from __future__ import annotations

import json
import os
from functools import lru_cache

import geolib as G


def client_projects(email: str) -> frozenset[str]:
    """Fail closed when the local customer allowlist is absent or malformed."""
    path = G.WORK / "client_access.json"
    try:
        clients = json.loads(path.read_text("utf-8"))["clients"]
        entry = {key.casefold(): value for key, value in clients.items()}[email.casefold()]
        if not isinstance(entry, list):
            return frozenset()
        slugs = frozenset(slug for slug in entry if isinstance(slug, str)
                          and G.SLUG_OK.fullmatch(slug))
        return frozenset(slug for slug in slugs if (G.WORK / slug / "geo.json").is_file())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return frozenset()


@lru_cache(maxsize=2)
def _key_client(team_domain: str):
    import jwt
    return jwt.PyJWKClient(f"{team_domain}/cdn-cgi/access/certs",
                           cache_jwk_set=True, lifespan=3600, timeout=5)


def verified_client_projects(access_jwt: str | None) -> frozenset[str]:
    """Trust only a signed JWT for this Access app and an explicitly listed email."""
    team = os.environ.get("GEOLOOK_CF_ACCESS_TEAM", "").rstrip("/")
    audience = os.environ.get("GEOLOOK_CF_ACCESS_AUD", "")
    if not access_jwt or not team.endswith(".cloudflareaccess.com") or not team.startswith("https://") or not audience:
        return frozenset()
    try:
        import jwt
        key = _key_client(team).get_signing_key_from_jwt(access_jwt)
        claims = jwt.decode(access_jwt, key.key, algorithms=["RS256"],
                            audience=audience, issuer=team,
                            options={"require": ["exp", "iat", "iss", "aud", "email"]})
        email = claims["email"]
        return client_projects(email) if isinstance(email, str) else frozenset()
    except Exception:
        return frozenset()
