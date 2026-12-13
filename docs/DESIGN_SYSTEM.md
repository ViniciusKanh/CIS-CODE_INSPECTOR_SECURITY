# Design system — CIS

Identidade inspirada em centros de operações de segurança: escuro, denso em informação, com cor usada para significado (gravidade, estado, origem) e movimento apenas funcional (execução real, carregamento).

## Logotipo

Arquivos em `docs/brand/`: `cis-logo-horizontal.svg`, `cis-mark.svg` (compacto), `cis-logo-mono.svg` (monocromático, `currentColor`), `favicon.svg`.
Conceito: hexágono aberto em "C" (código e estrutura de defesa), atravessado por uma lente de inspeção e um feixe que termina num nó violeta (camada de IA). Área de proteção mínima: altura do nó violeta ao redor da marca. Tamanho mínimo da marca: 16 px (favicon).

## Tokens (`frontend/src/index.css › @theme`)

| Token | Valor | Uso |
|---|---|---|
| `ink-950` | #070B14 | Fundo principal |
| `ink-900` | #0D1424 | Fundo secundário |
| `ink-800` / `ink-700` | #131D30 / #1A2740 | Superfícies e trilhas |
| `line` / `line-strong` | #233249 / #2F4260 | Bordas |
| `cyber` | #00E5A0 | Ação primária, sucesso, marca |
| `tech` | #38BDF8 | Informação, links, gravidade Low |
| `ai` | #A78BFA | IA, demonstração, ferramentas |
| `crit` / `high` / `medium` | #EF4444 / #F97316 / #FACC15 | Gravidades |
| `fg` / `muted` / `dim` | #F1F5F9 / #94A3B8 / #64748B | Texto |

Tipografia (empacotada localmente, sem CDN): **Space Grotesk** (títulos, números), **Inter** (texto), **JetBrains Mono** (rótulos técnicos, código, IDs). Rótulos de seção usam a classe `eyebrow` (mono, caixa alta, espaçamento 0,18em).

## Componentes (`src/components/ui.tsx`)

`Panel`, `PageHeader`, `Button` (primary/ghost/subtle/danger), `SeverityBadge`, `Confidence` (barras), `StatePill`, `StatusDot` (pulsa só em execução real), `Stat`, `ScoreRing`, `Progress` (varredura animada só quando a auditoria está em execução), `SeverityBar`, `Tabs`, `Field`, `Toggle`, `Modal`, `KV`, `Notice` (info/warn/ai/ok), `Empty`, `Loading`, `ErrorBox`, `SafeMarkdown` (sem HTML), `Copy`. Gráficos padronizados em `charts.tsx`; código em `CodeViewer` (Monaco, tema `cis-dark`); diffs em `DiffView`.

## Regras

- Gravidade, confiança e estado são sempre exibidos como dimensões distintas.
- Dados de demonstração exibem faixa violeta persistente e ficam em banco separado.
- Ferramentas indisponíveis aparecem como "indisponível", nunca com números.
- Respeita `prefers-reduced-motion`; foco visível em todos os controles.
