"""Private PEM root bundles and the TLS contexts built from them.

The business ingress (``/app``) trusts two things at the same time: the
operating system's CA store and an operator-supplied PEM bundle that may hold
both the old and the new internal CA during a certificate rotation.  The
management ingress and the trial probe deliberately use only the system store.

Only CA certificates are accepted as trust anchors.  Parsing is strict (no
unexpected text, strict base64, DER must parse, CA basic constraint required)
so that a typo cannot silently turn into "system roots only".
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import re
import ssl

MAX_BUNDLE_CHARS = 1_000_000
MAX_CERTIFICATES = 64
MAX_CERTIFICATE_CHARS = 128_000

_CERTIFICATE_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----(?P<body>.*?)-----END CERTIFICATE-----",
    re.DOTALL,
)


class RootsError(ValueError):
    """The supplied PEM bundle is not a usable set of CA certificates."""


def _outside_text_is_benign(text: str) -> bool:
    """Allow only blank lines and ``#`` comments outside PEM blocks."""

    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return False
    return True


def _decode_block(body: str) -> bytes:
    compact = "".join(body.split())
    if not compact:
        raise RootsError("根包中有空的证书块")
    try:
        raw = base64.b64decode(compact.encode("ascii", "strict"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise RootsError("根包中有证书的 PEM Base64 无法解析") from exc
    if not raw:
        raise RootsError("根包中有空的证书块")
    return raw


def _anchors_for(der: bytes) -> list[bytes]:
    """Return the CA certificates OpenSSL keeps as trust anchors for ``der``.

    A leaf certificate loads without an error but is dropped from the anchor
    list.  Requiring it to survive therefore rejects non-CA material while
    validating the DER structure at the same time.
    """

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=der)
        return list(context.get_ca_certs(binary_form=True))
    except (ssl.SSLError, ValueError) as exc:
        raise RootsError(f"根包中有证书无法解析：{exc}") from exc


def parse_root_bundle(raw: str) -> tuple[list[bytes], str]:
    """Validate a PEM bundle and return ``(DER certificates, normalized PEM)``.

    Duplicate certificates are removed while preserving the operator's order.
    An empty or whitespace-only bundle is the valid "no private roots" value.
    """

    if not isinstance(raw, str):
        raise RootsError("PEM 根包必须是文本")
    if len(raw) > MAX_BUNDLE_CHARS:
        raise RootsError(f"PEM 根包不能超过 {MAX_BUNDLE_CHARS} 个字符")

    text = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return [], ""

    certificates: list[bytes] = []
    cursor = 0
    for match in _CERTIFICATE_BLOCK.finditer(text):
        if not _outside_text_is_benign(text[cursor:match.start()]):
            raise RootsError("PEM 根包在证书块之外包含无法识别的内容")
        if len(match.group(0)) > MAX_CERTIFICATE_CHARS:
            raise RootsError("根包中的单个证书过长")
        der = _decode_block(match.group("body"))
        anchors = _anchors_for(der)
        if not anchors:
            raise RootsError("根包中的证书不是 CA 证书（缺少 CA 基本约束）")
        if der not in anchors:
            raise RootsError("根包中的证书无法作为信任锚")
        certificates.append(der)
        cursor = match.end()

    if not _outside_text_is_benign(text[cursor:]):
        raise RootsError("PEM 根包在证书块之外包含无法识别的内容")
    if not certificates:
        # Whitespace and CRLF-only input is handled above as "no private
        # roots".  Comments alone are suspicious: the operator probably meant
        # to add roots, so refuse rather than silently clearing trust.
        raise RootsError("PEM 根包中没有找到完整的 CERTIFICATE 证书块")
    if len(certificates) > MAX_CERTIFICATES:
        raise RootsError(f"PEM 根包最多包含 {MAX_CERTIFICATES} 个证书")

    unique: list[bytes] = []
    seen: set[bytes] = set()
    for der in certificates:
        if der not in seen:
            seen.add(der)
            unique.append(der)
    normalized = "\n".join(
        ssl.DER_cert_to_PEM_cert(der).strip() for der in unique
    ) + "\n"
    return unique, normalized


def normalize_root_bundle(raw: str) -> str:
    """Return canonical PEM text; raises :class:`RootsError` when invalid."""

    return parse_root_bundle(raw)[1]


def _certificate_label(der: bytes) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=der)
        info = (context.get_ca_certs() or [{}])[0]
    except (ssl.SSLError, ValueError, IndexError):
        return "未知证书"
    labels: list[str] = []
    for rdn in info.get("subject") or ():
        for key, value in rdn:
            if key in {"commonName", "organizationName"} and value:
                labels.append(str(value))
    return " / ".join(labels) or "未命名 CA"


@functools.lru_cache(maxsize=32)
def describe_root_bundle(pem: str) -> dict:
    """Summarize a stored bundle for the panel and audit log.

    The result is cached by exact PEM text, so an in-flight request that still
    holds the old bundle never sees the summary of a newer one.
    """

    if not isinstance(pem, str) or not pem.strip():
        return {"count": 0, "certificates": []}
    try:
        certificates, _ = parse_root_bundle(pem)
    except RootsError as exc:
        return {"count": 0, "certificates": [], "error": str(exc)}
    described = []
    for der in certificates:
        digest = hashlib.sha256(der).hexdigest()
        described.append(
            {
                "subject": _certificate_label(der),
                "sha256": digest,
                "sha256_short": digest[:16],
            }
        )
    return {"count": len(described), "certificates": described}


@functools.lru_cache(maxsize=1)
def system_ssl_context() -> ssl.SSLContext:
    """The system trust store, used by management traffic and trial probes."""

    return ssl.create_default_context()


@functools.lru_cache(maxsize=16)
def business_ssl_context(roots_pem: str) -> ssl.SSLContext:
    """System roots plus this bundle, with hostname checking enabled.

    Caching is keyed by the bundle text: a request always builds the context
    from the same pair of target + roots it read at request start.
    """

    context = ssl.create_default_context()
    if roots_pem.strip():
        context.load_verify_locations(cadata=roots_pem)
    return context
