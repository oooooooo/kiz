"""Checks that a request to the shared dashboard came through Cloudflare Access.

The dashboard is shared through a Cloudflare Tunnel, behind a Cloudflare Access application. If that
application were missing or wrong, the tunnel alone would publish the dashboard to anyone, so the
dashboard also checks, itself, the token Access adds to every request it lets through
(Cf-Access-Jwt-Assertion): an RS256 JWT signed by the team's keys, for this application (aud), not expired.

Standard library only: the RSA signature is checked with pow() (PKCS#1 v1.5, SHA-256). Nothing is
signed or decrypted here, so no secret key is involved.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
import urllib.request

# DER prefix of a SHA-256 DigestInfo (RFC 8017, section 9.2)
_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_LEEWAY = 60          # seconds of clock difference allowed for nbf / exp
_KEYS_TTL = 3600      # keys are kept an hour
_REFETCH_GAP = 60     # an unknown key id refetches at most once a minute


class Refused(Exception):
    """The request did not come through this Access application (the reason is for the log only)."""


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "kiz-dashboard"})
    with urllib.request.urlopen(req, timeout=10) as r:   # https only, built from a checked team name  # nosec B310
        return json.loads(r.read(1_000_000))


def _b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


class Verifier:
    def __init__(self, team: str, aud: str, fetch=None):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", team or ""):
            raise ValueError(f"not a Cloudflare Access team name: {team!r} (the part before .cloudflareaccess.com)")
        if not re.fullmatch(r"[0-9a-f]{64}", aud or ""):
            raise ValueError("not a Cloudflare Access application audience (AUD) tag: 64 hex characters")
        self.issuer = f"https://{team}.cloudflareaccess.com"
        self.aud = aud
        self.fetch = fetch or fetch_json
        self.keys: dict[str, tuple[int, int]] = {}
        self.fetched = 0.0      # last fetch that worked
        self.tried = None       # last attempt, worked or not: the once-a-minute limit counts failures too
        self.lock = threading.Lock()

    def _key(self, kid: str) -> tuple[int, int]:
        with self.lock:
            now = time.monotonic()
            stale = now - self.fetched > _KEYS_TTL
            may_try = self.tried is None or now - self.tried > _REFETCH_GAP
            if (kid not in self.keys or stale) and may_try:
                self.tried = now
                keys = {}
                for k in self.fetch(f"{self.issuer}/cdn-cgi/access/certs").get("keys", []):
                    if k.get("kty") == "RSA" and k.get("kid"):
                        keys[k["kid"]] = (int.from_bytes(_b64(k["n"]), "big"), int.from_bytes(_b64(k["e"]), "big"))
                self.keys, self.fetched = keys, now
            if kid not in self.keys:
                raise Refused(f"unknown signing key {kid!r}")
            return self.keys[kid]

    def verify(self, token: str) -> dict:
        """The token's claims when it is a valid Access token for this application; Refused otherwise."""
        try:
            head_b64, body_b64, sig_b64 = token.split(".")
            head, claims, sig = json.loads(_b64(head_b64)), json.loads(_b64(body_b64)), _b64(sig_b64)
        except (ValueError, AttributeError) as e:
            raise Refused(f"not a JWT: {e}") from None
        if not isinstance(head, dict) or not isinstance(claims, dict):
            raise Refused("not a JWT")
        if head.get("alg") != "RS256":   # never "none", never HS256 with the public key as a secret
            raise Refused(f"algorithm {head.get('alg')!r}")
        n, e = self._key(str(head.get("kid", "")))
        k = (n.bit_length() + 7) // 8
        if len(sig) != k:
            raise Refused("signature length")
        em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
        t = _DIGEST_INFO + hashlib.sha256(f"{head_b64}.{body_b64}".encode()).digest()
        expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        if not hmac.compare_digest(em, expected):
            raise Refused("bad signature")
        now = time.time()
        aud = claims.get("aud")
        if self.aud not in (aud if isinstance(aud, list) else [aud]):
            raise Refused("another application")
        if claims.get("iss") != self.issuer:
            raise Refused("another team")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - _LEEWAY:
            raise Refused("expired")
        if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now + _LEEWAY:
            raise Refused("not yet valid")
        return claims
