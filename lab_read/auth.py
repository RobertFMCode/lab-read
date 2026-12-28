"""Who may call the tools: OAuth 2.1 access tokens from Authentik (project 11).

Open WebUI signs each user in to lab-read with its oauth_2.1_static mode and
sends that user's access token. A token is accepted only if Authentik signed it
for lab-read's own client: RS256 with a key from the issuer's JWKS, the
lab-read issuer, `aud` lab-read, not expired, and the user in lab-read-users.
The user's Open WebUI sign-in token (another audience) is refused: no token
passthrough. A refusal answers 401 with a pointer to the resource metadata
(RFC 9728), which is how Open WebUI finds where to sign in.
"""
import json
import os
import threading
import time

import jwt
import requests

ISSUER = os.environ.get("LABREAD_OAUTH_ISSUER",
                        "https://auth.lab.example.com/application/o/lab-read/")
AUDIENCE = os.environ.get("LABREAD_OAUTH_AUDIENCE", "lab-read")
GROUP = os.environ.get("LABREAD_OAUTH_GROUP", "lab-read-users")
# The URL Open WebUI calls: the resource the tokens are for.
RESOURCE = os.environ.get("LABREAD_RESOURCE", "http://127.0.0.1:8765/mcp")
SCOPES = ["openid", "profile", "offline_access"]
LEEWAY = 30            # seconds of clock skew allowed on exp, nbf and iat
JWKS_MIN_REFRESH = 300  # fetch the key set at most every five minutes

METADATA_PATHS = ("/.well-known/oauth-protected-resource",
                  "/.well-known/oauth-protected-resource/mcp")
METADATA_URL = RESOURCE.rsplit("/mcp", 1)[0] + METADATA_PATHS[1]


def metadata():
    """Protected resource metadata (RFC 9728)."""
    return {"resource": RESOURCE, "authorization_servers": [ISSUER],
            "scopes_supported": SCOPES, "bearer_methods_supported": ["header"]}


class Keys:
    """The issuer's signing keys, fetched on demand and refreshed when a token
    names a key not yet seen (at most every JWKS_MIN_REFRESH seconds)."""

    def __init__(self, fetch=None):
        self._fetch = fetch or self._get
        # None until the first fetch: time.monotonic() counts from boot, so a 0 here
        # refused every token for the first JWKS_MIN_REFRESH seconds after a boot.
        self._keys, self._at, self._lock = {}, None, threading.Lock()

    @staticmethod
    def _get():
        conf = requests.get(ISSUER + ".well-known/openid-configuration", timeout=10)
        conf.raise_for_status()
        r = requests.get(conf.json()["jwks_uri"], timeout=10)
        r.raise_for_status()
        return r.json()

    def key(self, kid):
        with self._lock:
            due = self._at is None or time.monotonic() - self._at > JWKS_MIN_REFRESH
            if kid not in self._keys and due:
                jwks = self._fetch()
                self._keys = {k["kid"]: jwt.PyJWK(k).key for k in jwks.get("keys", [])
                              if k.get("kty") == "RSA" and "kid" in k}
                self._at = time.monotonic()
            return self._keys.get(kid)


class Refused(Exception):
    """A token that doesn't pass; the message says why (for the audit log)."""


def check(token, keys):
    """The claims of an acceptable access token; Refused otherwise."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise Refused("not a JWT") from None
    if header.get("alg") != "RS256":
        raise Refused("algorithm not RS256")
    key = keys.key(header.get("kid"))
    if key is None:
        raise Refused("unknown signing key")
    try:
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
                            leeway=LEEWAY, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.ExpiredSignatureError:
        raise Refused("expired") from None
    except jwt.InvalidAudienceError:
        raise Refused("issued for another audience") from None
    except jwt.InvalidIssuerError:
        raise Refused("another issuer") from None
    except jwt.PyJWTError as e:
        raise Refused(f"invalid: {type(e).__name__}") from None
    if GROUP not in (claims.get("groups") or []):
        raise Refused(f"not in {GROUP}")
    return claims


class TokenAuth:
    """ASGI middleware: the resource metadata is public; everything else needs a
    token that passes check(). The caller's identity goes into scope['state']."""

    def __init__(self, app, keys=None, on_refused=None):
        self.app, self.keys = app, keys or Keys()
        self.on_refused = on_refused or (lambda reason: None)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["path"] in METADATA_PATHS and scope["method"] == "GET":
            body = json.dumps(metadata()).encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json")]})
            return await send({"type": "http.response.body", "body": body})
        auth = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        scheme, _, token = auth.partition(" ")
        try:
            if scheme.lower() != "bearer" or not token:
                raise Refused("no bearer token")
            claims = check(token.strip(), self.keys)
        except Refused as e:
            self.on_refused(str(e))
            challenge = f'Bearer resource_metadata="{METADATA_URL}", error="invalid_token"'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"text/plain"),
                                    (b"www-authenticate", challenge.encode())]})
            return await send({"type": "http.response.body", "body": b"unauthorized\n"})
        scope.setdefault("state", {})["user"] = {
            "sub": claims["sub"], "name": claims.get("preferred_username", ""),
            "groups": claims.get("groups", [])}
        await self.app(scope, receive, send)
