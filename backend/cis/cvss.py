"""Cálculo da pontuação base CVSS v3.x a partir do vetor (especificação FIRST CVSS v3.1).

Usado somente quando a fonte (OSV/scanner) fornece um vetor. O CIS não inventa
vetores CVSS para achados de regras próprias.
"""
import math

W = {
    'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
    'AC': {'L': 0.77, 'H': 0.44},
    'UI': {'N': 0.85, 'R': 0.62},
    'C': {'H': 0.56, 'L': 0.22, 'N': 0}, 'I': {'H': 0.56, 'L': 0.22, 'N': 0}, 'A': {'H': 0.56, 'L': 0.22, 'N': 0},
}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vector: str):
    """Retorna a pontuação base (float) ou None se o vetor não for CVSS v3 válido."""
    if not vector or not vector.startswith('CVSS:3.'):
        return None
    try:
        parts = dict(p.split(':', 1) for p in vector.split('/')[1:])
        scope_changed = parts['S'] == 'C'
        pr = {'N': 0.85, 'L': 0.68 if scope_changed else 0.62, 'H': 0.5 if scope_changed else 0.27}[parts['PR']]
        iss = 1 - (1 - W['C'][parts['C']]) * (1 - W['I'][parts['I']]) * (1 - W['A'][parts['A']])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploitability = 8.22 * W['AV'][parts['AV']] * W['AC'][parts['AC']] * pr * W['UI'][parts['UI']]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + exploitability) if scope_changed else impact + exploitability
    return _roundup(min(raw, 10))


def severity_from_score(score):
    if score is None:
        return None
    if score >= 9.0:
        return 'CRITICAL'
    if score >= 7.0:
        return 'HIGH'
    if score >= 4.0:
        return 'MEDIUM'
    if score > 0:
        return 'LOW'
    return 'INFO'
