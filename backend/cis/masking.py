"""Mascaramento de informações sensíveis em logs, trechos de código e relatórios."""
import re

# Padrões de alto sinal para tokens conhecidos.
TOKEN_PATTERNS = [
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b'),
    re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'),
    re.compile(r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b'),
    re.compile(r'\bgsk_[A-Za-z0-9]{20,}\b'),
    re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b'),
    re.compile(r'\bglpat-[A-Za-z0-9_\-]{20,}\b'),
    re.compile(r'\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),  # JWT
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
]
ASSIGNMENT = re.compile(r'''(?i)((?:api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret|private[_-]?key|database[_-]?url|connection[_-]?string|auth)[A-Za-z0-9_\-]*\s*['"]?\s*[:=]\s*['"]?)([^'"\s,;]{4,})''')
URL_CREDENTIALS = re.compile(r'([a-z][a-z0-9+.\-]*://[^:/\s@]+:)([^@\s/]+)(@)', re.I)
MASK = '••••••••'


def mask_text(text: str) -> str:
    """Substitui valores sensíveis conhecidos por um marcador fixo (não revela o tamanho)."""
    if not text:
        return text
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub(MASK, text)
    text = URL_CREDENTIALS.sub(lambda m: m.group(1) + MASK + m.group(3), text)
    text = ASSIGNMENT.sub(lambda m: m.group(1) + MASK, text)
    return text


def mask_lines(lines, sensitive_lines=()):
    """Mascara linhas inteiras marcadas como sensíveis e aplica padrões nas demais."""
    sensitive = set(sensitive_lines)
    out = []
    for number, line in enumerate(lines, 1):
        if number in sensitive:
            indent = len(line) - len(line.lstrip())
            out.append(line[:indent] + '[conteúdo sensível mascarado pelo CIS]')
        else:
            out.append(mask_text(line))
    return out
