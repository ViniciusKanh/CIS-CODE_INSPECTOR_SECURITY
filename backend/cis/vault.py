"""Cofre de segredos: cifra chaves de API (Gemini, OpenAI, …) e credenciais do Turso em repouso.

Usa Fernet (AES-128-CBC + HMAC-SHA256) da biblioteca ``cryptography``. A chave-mestra vem de:
1. variável de ambiente ``CIS_SECRET_KEY`` (obrigatória em produção/Vercel, onde o disco é efêmero);
2. senão, do arquivo ``data/secret.key`` (gerado automaticamente, permissão 0600).

Assim as chaves funcionam sem depender do pacote ``keyring`` do sistema operacional.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path

from . import config

try:
    from cryptography.fernet import Fernet, InvalidToken
    _AVAILABLE = True
except Exception:  # noqa: BLE001 — cryptography ausente: cofre indisponível, cai para env/keyring
    Fernet = None
    InvalidToken = Exception
    _AVAILABLE = False


class VaultError(RuntimeError):
    pass


_cache: dict[str, object] = {}


def available() -> bool:
    return _AVAILABLE


def _normalize(raw: str) -> bytes:
    """Aceita uma chave Fernet pronta (32 bytes em base64 urlsafe) ou deriva 32 bytes de qualquer segredo."""
    raw = raw.strip()
    try:
        if len(base64.urlsafe_b64decode(raw)) == 32:
            return raw.encode()
    except Exception:  # noqa: BLE001
        pass
    import hashlib
    return base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest())


def _fernet():
    if not _AVAILABLE:
        raise VaultError('Cofre indisponível: biblioteca "cryptography" não instalada.')
    if 'f' in _cache:
        return _cache['f']
    env = os.environ.get('CIS_SECRET_KEY')
    if env:
        key = _normalize(env)
    else:
        from . import store
        path = store.data_dir()
        path.mkdir(parents=True, exist_ok=True)
        key_file = path / 'secret.key'
        if key_file.exists():
            key = key_file.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            key_file.write_bytes(key)
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
    f = Fernet(key)
    _cache['f'] = f
    return f


def reset_cache():
    _cache.clear()


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise VaultError('Não foi possível decifrar o segredo (chave-mestra mudou?).') from exc


def source_description() -> str:
    if not _AVAILABLE:
        return 'indisponível (instale cryptography)'
    return 'variável de ambiente CIS_SECRET_KEY' if os.environ.get('CIS_SECRET_KEY') else 'arquivo local data/secret.key'
