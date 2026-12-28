"""Project 11: lab-read accepts only Authentik tokens issued for it."""
import asyncio
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from lab_read import auth

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
JWK.update(kid="k1", use="sig", alg="RS256")


def token(key=KEY, kid="k1", alg="RS256", **over):
    now = int(time.time())
    claims = {"iss": auth.ISSUER, "aud": auth.AUDIENCE, "sub": "u1", "iat": now,
              "exp": now + 300, "preferred_username": "admin", "groups": [auth.GROUP]}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def keys():
    return auth.Keys(fetch=lambda: {"keys": [JWK]})


def call(app, headers, path="/mcp", method="POST"):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(msg):
        sent.append(msg)
    scope = {"type": "http", "method": method, "path": path, "headers": headers}
    asyncio.run(app(scope, receive, send))
    return sent, scope


def bearer(t):
    return [(b"authorization", f"Bearer {t}".encode())]


def test_a_token_for_lab_read_passes_and_names_the_user():
    claims = auth.check(token(), keys())
    assert claims["sub"] == "u1"


@pytest.mark.parametrize("tok,why", [
    (token(aud="open-webui"), "issued for another audience"),     # token passthrough
    (token(iss="https://auth.example/application/o/open-webui/"), "another issuer"),
    (token(exp=int(time.time()) - 120), "expired"),
    (token(groups=["authentik Admins"]), "not in lab-read-users"),
    (token(groups=None), "not in lab-read-users"),
    (token(key=OTHER), "invalid: InvalidSignatureError"),         # forged signature
    (token(kid="nope"), "unknown signing key"),
    (token(alg="HS256", key="x" * 32), "algorithm not RS256"),    # algorithm swap
    (token(sub=None), "invalid: MissingRequiredClaimError"),
    ("not-a-jwt", "not a JWT"),
])
def test_refused_tokens(tok, why):
    with pytest.raises(auth.Refused, match=why):
        auth.check(tok, keys())


def test_unsigned_token_refused():
    none = jwt.encode({"iss": auth.ISSUER, "aud": auth.AUDIENCE}, None, algorithm="none")
    with pytest.raises(auth.Refused, match="algorithm not RS256"):
        auth.check(none, keys())


def test_middleware_401_points_to_the_metadata_and_records_why():
    reasons, reached = [], []

    async def inner(scope, receive, send):
        reached.append(scope["state"]["user"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
    app = auth.TokenAuth(inner, keys=keys(), on_refused=reasons.append)
    sent, _ = call(app, [])
    assert sent[0]["status"] == 401
    challenge = dict(sent[0]["headers"])[b"www-authenticate"].decode()
    assert 'resource_metadata="http://127.0.0.1:8765/.well-known/oauth-protected-resource/mcp"' in challenge
    sent, _ = call(app, bearer(token(aud="open-webui")))
    assert sent[0]["status"] == 401
    sent, _ = call(app, bearer(token()))
    assert sent[0]["status"] == 200
    assert reached == [{"sub": "u1", "name": "admin", "groups": ["lab-read-users"]}]
    assert reasons == ["no bearer token", "issued for another audience"]


def test_resource_metadata_is_public():
    async def inner(scope, receive, send):
        raise AssertionError("metadata must not reach the tools")
    for path in auth.METADATA_PATHS:
        sent, _ = call(auth.TokenAuth(inner, keys=keys()), [], path=path, method="GET")
        assert sent[0]["status"] == 200
        meta = json.loads(sent[1]["body"])
        assert meta["resource"] == "http://127.0.0.1:8765/mcp"
        assert meta["authorization_servers"] == [auth.ISSUER]


def test_keys_refresh_at_most_every_five_minutes():
    fetched = []

    def fetch():
        fetched.append(1)
        return {"keys": [JWK]}
    k = auth.Keys(fetch=fetch)
    assert k.key("k1") is not None and k.key("k1") is not None
    assert k.key("unknown") is None and k.key("unknown") is None
    assert fetched == [1]   # a flood of unknown key ids can't make it hammer Authentik


def test_keys_fetched_right_after_boot(monkeypatch):
    """time.monotonic() counts from boot: a machine up for less than
    JWKS_MIN_REFRESH seconds must still fetch the keys the first time
    (found by lab-read's first CI run, on a freshly booted runner)."""
    monkeypatch.setattr(auth.time, "monotonic", lambda: 12.0)
    calls = []
    k = auth.Keys(fetch=lambda: calls.append(1) or {"keys": [JWK]})
    assert k.key("k1") is not None
    assert k.key("unknown") is None and len(calls) == 1  # still rate-limited after that
