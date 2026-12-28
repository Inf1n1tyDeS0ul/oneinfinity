"""Regression test for the cryptography / pyOpenSSL / passlib upgrade
(see UPGRADE_AND_SBOM_PLAN.md, item 1.2).

Exercises the actual cryptography-dependent features this codebase relies
on, rather than testing the libraries' own internals:

- mitmproxy.certs.CertStore CA + leaf certificate generation with genuine
  RSA signature verification — the real primitive behind
  oneinfinity.mobile.mitmproxy_wrapper's TLS interception.
- msal.PublicClientApplication construction + account cache lookup — the
  real primitive behind oneinfinity.ai_security.auth.msal_token_helper
  (no live Azure tenant available here, so the full token-acquisition flow
  isn't exercised; this covers everything reachable without one).
- presidio_anonymizer.AnonymizerEngine construction (transitive consumer).
- androguard / apksigtool import (mobile APK analysis, transitive consumer).

This test caught a real regression during the upgrade: bcrypt 5.x's strict
72-byte password limit broke passlib's internal bcrypt self-test, which
broke mitmproxy's proxyauth addon import, which broke `mitmdump` entirely.
Fixed by upgrading passlib (1.7.4 -> 1.9.6), not by downgrading bcrypt.
"""
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding


def test_mitmproxy_cert_generation_and_signature():
    from mitmproxy.certs import CertStore
    import tempfile
    import os

    tmpdir = tempfile.mkdtemp()
    cs = CertStore.from_store(os.path.join(tmpdir, "certs"), "mitmproxy", 2048)
    ca_cert = cs.default_ca._cert
    assert ca_cert.subject.rfc4514_string() == "O=mitmproxy,CN=mitmproxy"

    entry = cs.get_cert("example.com", [x509.DNSName("example.com")])
    assert entry.cert.cn == "example.com"
    dns_names = entry.cert.altnames.get_values_for_type(x509.DNSName)
    assert dns_names == ["example.com"]

    # Real signature verification: the leaf cert must genuinely be signed by
    # the CA key, not just carry the right fields.
    leaf = entry.cert._cert
    ca_cert.public_key().verify(
        leaf.signature,
        leaf.tbs_certificate_bytes,
        padding.PKCS1v15(),
        leaf.signature_hash_algorithm,
    )


def test_mitmdump_cli_boots():
    """Full CLI boot, not just module import — this is what caught the
    passlib/bcrypt breakage that a plain `import mitmproxy` missed."""
    result = subprocess.run(
        [sys.executable.replace("python", "mitmdump") if "venv" in sys.executable else "mitmdump", "--version"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "Mitmproxy:" in result.stdout


def test_msal_public_client_application_construction():
    import msal

    app = msal.PublicClientApplication(
        "00000000-0000-0000-0000-000000000000",
        authority="https://login.microsoftonline.com/common",
    )
    accounts = app.get_accounts()
    assert accounts == []

    import msal.oauth2cli.oidc  # noqa: F401 (internal crypto-touching module)


def test_presidio_anonymizer_engine_construction():
    from presidio_anonymizer import AnonymizerEngine

    AnonymizerEngine()


def test_mobile_apk_crypto_consumers_import():
    import androguard  # noqa: F401
    import apksigtool  # noqa: F401
