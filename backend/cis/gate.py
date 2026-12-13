"""Security Gate: política de aprovação para CI/CD e automações.

A política conta somente achados abertos (exclui falsos positivos, riscos aceitos
e corrigidos) com confiança mínima configurável. Valor -1 desativa o limite.
"""
from .models import OPEN_STATES

CONF_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2}


def evaluate(findings, policy: dict):
    min_conf = CONF_ORDER.get(str(policy.get('min_confidence', 'MEDIUM')).upper(), 1)
    relevant = [f for f in findings if f.get('status', 'REVIEW_REQUIRED') in OPEN_STATES and CONF_ORDER.get(f.get('confidence', 'MEDIUM'), 1) >= min_conf]
    counts = {s: sum(1 for f in relevant if f['severity'] == s) for s in ('CRITICAL', 'HIGH', 'MEDIUM')}
    reasons = []
    for sev, key in (('CRITICAL', 'max_critical'), ('HIGH', 'max_high'), ('MEDIUM', 'max_medium')):
        limit = int(policy.get(key, -1))
        if limit >= 0 and counts[sev] > limit:
            reasons.append(f'{counts[sev]} achado(s) {sev} acima do limite {limit}')
    return {'passed': not reasons, 'reasons': reasons, 'counts': counts, 'policy': policy,
            'note': 'Aprovação no gate não certifica segurança; reflete apenas a política sobre os achados desta auditoria.'}
