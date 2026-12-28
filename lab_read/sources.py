"""The two read-only sources: the Wazuh indexer (through the SSH tunnel) and Loki.

Credentials come from files, never the environment of the model: systemd hands
them to the service in $CREDENTIALS_DIRECTORY (LoadCredential=).
"""
import os
import pathlib
import ssl

import requests
from requests.adapters import HTTPAdapter

INDEXER = os.environ.get("LABREAD_INDEXER_URL", "https://127.0.0.1:9200")
INDEXER_USER = os.environ.get("LABREAD_INDEXER_USER", "labread")
# The indexer's certificate (127.0.0.1) is signed by Wazuh's own root.
INDEXER_CA = os.environ.get("LABREAD_INDEXER_CA", "/etc/lab-read/wazuh-root-ca.pem")
LOKI = os.environ.get("LABREAD_LOKI_URL", "https://loki.lab.example.com")
LOKI_USER = "reader"   # homelab-iac's read-only Loki account
TIMEOUT = 30


class _IndexerTLS(HTTPAdapter):
    """Verify the indexer against Wazuh's root, without Python 3.13+'s strict X.509
    flag: the root Wazuh generates has no key-usage extension, which strict mode
    refuses. The chain and the 127.0.0.1 name are still checked."""

    def init_poolmanager(self, *args, **kwargs):
        ctx = ssl.create_default_context(cafile=INDEXER_CA)
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        kwargs["ssl_context"] = ctx
        super().init_poolmanager(*args, **kwargs)


_indexer = None


def _indexer_session():
    """One session, made on first use (the CA file exists only on the PC)."""
    global _indexer
    if _indexer is None:
        _indexer = requests.Session()
        _indexer.mount("https://", _IndexerTLS())
    return _indexer


def secret(name):
    """Read a credential file from $CREDENTIALS_DIRECTORY (or LABREAD_SECRETS_DIR)."""
    base = os.environ.get("CREDENTIALS_DIRECTORY") or os.environ.get("LABREAD_SECRETS_DIR")
    if not base:
        raise RuntimeError("no CREDENTIALS_DIRECTORY: run under systemd or set LABREAD_SECRETS_DIR")
    return (pathlib.Path(base) / name).read_text().strip()


def indexer_search(index, body):
    """POST a search to the indexer as the read-only account; returns the JSON."""
    r = _indexer_session().post(f"{INDEXER}/{index}/_search", json=body,
                   auth=(INDEXER_USER, secret("indexer-password")), timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def loki_query(query):
    """Run an instant LogQL query as Loki's read-only account; returns data.result."""
    r = requests.get(f"{LOKI}/loki/api/v1/query", params={"query": query},
                  auth=(LOKI_USER, secret("loki-password")), timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()["data"]["result"]
