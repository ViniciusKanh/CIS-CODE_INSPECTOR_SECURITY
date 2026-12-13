# Metodologia do indicador de segurança (Security Score)

O indicador é uma **heurística de priorização**, não uma garantia nem certificação de segurança.

## Fórmula

```
penalidade = Σ peso(gravidade) × fator(confiança)     para achados não marcados como Falso positivo ou Corrigido
score      = round(100 × e^(−penalidade / 60))
```

| Gravidade | Peso | | Confiança | Fator |
|---|---|---|---|---|
| Critical | 25 | | Alta | 1,0 |
| High | 10 | | Média | 0,7 |
| Medium | 4 | | Baixa | 0,4 |
| Low | 1 | | | |
| Informational | 0 | | | |

Notas: A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · E ≥ 20 · F < 20. A curva exponencial evita valores negativos e dá retornos decrescentes para grandes volumes de achados de baixa relevância.

A postura do Command Center é a média dos indicadores das 10 auditorias concluídas mais recentes do workspace.

## Cobertura (reportada separadamente)

`file_coverage = inspecionados / (inspecionados + não suportados + acima do limite + ilegíveis)`. Arquivos excluídos por política (ex.: `node_modules`) não entram no denominador. O relatório lista ferramentas executadas, indisponíveis e ignoradas, e as lacunas (DAST, histórico Git, CVEs não consultadas).

## Prioridade dos achados

`risco = peso × fator` → P1 ≥ 10 · P2 ≥ 4 · P3 ≥ 1 · P4 < 1. Achados corroborados por ferramentas independentes sobem um nível de confiança.

## Limitações

- Não mede explorabilidade, exposição real ou controles compensatórios.
- Depende das regras e ferramentas efetivamente executadas: uma auditoria com menos ferramentas pode ter indicador maior sem ser mais segura.
- Regras heurísticas geram falsos positivos; decisões humanas (falso positivo) alteram o indicador e ficam registradas com justificativa.
