"""Contrato de dados dos achados de segurança do CIS.

Gravidade, confiança e estado de validação são dimensões independentes:
- gravidade: impacto potencial caso o achado seja real;
- confiança: quão forte é a evidência coletada pela ferramenta/agente;
- estado: decisão humana ou validação registrada sobre o achado.
"""
from dataclasses import dataclass, asdict, field
import hashlib

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
SEVERITY_LABELS = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'INFO': 'Informational'}
CONFIDENCES = ('HIGH', 'MEDIUM', 'LOW')

# Estados de validação. REVIEW_REQUIRED é o estado inicial de todo achado.
VALIDATION_STATES = (
    'REVIEW_REQUIRED', 'CONFIRMED', 'PROBABLE', 'SUSPECTED', 'FALSE_POSITIVE',
    'RISK_ACCEPTED', 'IN_REMEDIATION', 'FIXED', 'REOPENED',
)
STATE_LABELS = {
    'REVIEW_REQUIRED': 'Revisão necessária', 'CONFIRMED': 'Confirmado', 'PROBABLE': 'Provável',
    'SUSPECTED': 'Suspeito', 'FALSE_POSITIVE': 'Falso positivo', 'RISK_ACCEPTED': 'Risco aceito',
    'IN_REMEDIATION': 'Em correção', 'FIXED': 'Corrigido', 'REOPENED': 'Reaberto',
}
OPEN_STATES = {'REVIEW_REQUIRED', 'CONFIRMED', 'PROBABLE', 'SUSPECTED', 'IN_REMEDIATION', 'REOPENED'}
# Estados que exigem justificativa textual (rastreabilidade de decisões de risco).
NOTE_REQUIRED = {'FALSE_POSITIVE', 'RISK_ACCEPTED', 'CONFIRMED', 'FIXED'}


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


@dataclass(frozen=True)
class Finding:
    rule: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    cwe: str
    evidence: str
    remediation: str
    confidence: str = 'MEDIUM'
    scanner: str = 'cis-static'
    description: str = ''
    impact: str = ''
    conditions: str = ''
    cve: str = ''
    end_line: int = 0
    agent: str = 'Static Code Inspector'
    tests: str = ''
    references: tuple = field(default_factory=tuple)
    cvss: str = ''

    def to_dict(self):
        result = asdict(self)
        result['references'] = list(self.references)
        # Identidade estável por regra/arquivo/linha (compatível com a versão 0.1).
        result['id'] = hashlib.sha256(f'{self.rule}|{self.file}|{self.line}'.encode()).hexdigest()[:20]
        result['status'] = 'REVIEW_REQUIRED'
        if not result['end_line']:
            result['end_line'] = self.line
        return result
