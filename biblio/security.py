# -*- coding: utf-8 -*-
"""
Primitivas de seguranca (propositalmente fracas).

Concentra criptografia fraca (MD5) e um emissor/verificador de JWT quebrado,
usados pelo blueprint de API. Segredo fraco + aceitacao de alg:none.
"""
import base64
import hashlib
import hmac
import json

# VULN (CWE-798): segredo de assinatura hardcoded e fraco. Tambem vaza em /api/config.
JWT_SECRET = "biblio-jwt-secret-2024"


def md5_hex(text):
    # VULN (CWE-327 / CWE-916): MD5 sem sal para senhas.
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(seg):
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def issue(user_id, username, role, ttl=43200):
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": user_id, "username": username, "role": role, "exp_in": ttl}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = (h + "." + p).encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return h + "." + p + "." + _b64url(sig)


def verify(token):
    """
    VULN (CWE-347 Broken Auth): aceita alg:none (sem assinatura) e valida
    HS256 com um segredo fraco/vazado. Nao checa expiracao.
    """
    try:
        h_seg, p_seg, sig_seg = token.split(".")
        header = json.loads(_b64url_decode(h_seg))
        payload = json.loads(_b64url_decode(p_seg))
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            return payload  # <-- aceita token sem assinatura
        signing_input = (h_seg + "." + p_seg).encode()
        expected = _b64url(hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest())
        if hmac.compare_digest(expected, sig_seg):
            return payload
        return None
    except Exception:
        return None
