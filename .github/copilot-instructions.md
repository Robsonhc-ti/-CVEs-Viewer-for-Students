# Diretrizes do Projeto: CVE Enterprise & Study Monitor

## 1. Visão Geral
Aplicação web responsiva (Mobile-First e Desktop) em Português (Brasil) com tom corporativo e profissional por padrão, unindo **Gestão Prática de Vulnerabilidades** com **Estudo Didático de Cibersegurança** (conectando `CVE → CPE → CWE → CAPEC`).

## 2. Stack e Fase Atual
- **Backend:** Node.js (`"type": "module"`) com Express.
- **Frontend:** HTML5 semântico, CSS3 moderno (variáveis CSS, Grid/Flexbox, sem frameworks externos) e Vanilla JavaScript (ES Modules).
- **Fase Atual:** Front-end funcional completo + backend Express integrado à NVD API 2.0, ao catálogo público CISA KEV, ao Google Gemini e ao MySQL da Hostinger via `DATABASE_URL`. Crie `vulnerabilidades` e `estudos_ia` na inicialização; persista CVEs traduzidos e dossiês gerados e reutilize os registros existentes. Sem conexão MySQL, mantenha o fallback em memória e os dados simulados em `src/data/mockCves.js` para indisponibilidade da NVD. **Não conectar PostgreSQL nesta etapa.**
- **Integrações externas:** Mantenha chamadas à NVD, CISA KEV e Gemini isoladas em serviços de `src/services/`; use o SDK oficial `@google/genai` com o modelo `gemini-3.5-flash-lite`. Segredos devem ser lidos do ambiente e nunca expostos ao frontend. O tutor deve permanecer stateless no servidor, recebendo o histórico mantido pelo navegador.

## 3. Identidade Visual (Tema Claro Corporativo)
- **Fundo Principal:** `#F8FAFC` (Branco Gelo) | **Superfícies:** `#FFFFFF` (Branco Puro) | **Bordas:** `#E2E8F0`
- Cards, painel retrátil, campos e modais devem usar superfície branca, bordas sutis e sombra suave (`0 1px 3px rgba(15, 23, 42, 0.06)`).
- **Cabeçalho:** fundo branco com títulos em Azul Marinho `#0F172A`, mantendo texto e metadados legíveis.
- **Títulos:** Azul Marinho `#0F172A` | **Texto principal:** Grafite Escuro `#1E293B` | **Texto secundário/metadados:** Cinza Ardósia `#475569` ou `#64748B`
- **Destaque:** Azul Royal `#2563EB` | **Hover:** `#1D4ED8` para botões primários, links, foco de campos e elementos ativos.
- **Tipografia:** `'Inter'` para textos gerais; `'JetBrains Mono'` para IDs técnicos (`CVE`, `CWE`, `CAPEC`, `CPE`).
- **Badges semânticos:** usar fundos pastel, texto e bordas com contraste adequado:
  - Crítico: fundo `#FEE2E2`, texto `#B91C1C`, borda `#FECACA`
  - Alto: fundo `#FFEDD5`, texto `#C2410C`, borda `#FED7AA`
  - Médio: fundo `#FEF3C7`, texto `#B45309`, borda `#FDE68A`
  - Baixo: fundo `#DBEAFE`, texto `#1D4ED8`, borda `#BFDBFE`
  - Zero-Day / Exploração Ativa: fundo `#F3E8FF`, texto `#7E22CE`, borda `#E9D5FF`
  - Tecnologia Afetada / Chip Selecionado: fundo `#DCFCE7`, texto `#15803D`, borda `#BBF7D0`

## 4. Regras de Interface e Negócio (Obrigatórias)
- **Cabeçalho Limpo:** Não incluir botões de "Modo Corporativo", "Meu Ambiente" ou "Tutor IA" no topo global. O tom corporativo é padrão em toda a interface.
- **Painel Retrátil de Tecnologias (Accordion):** Logo acima do feed, um painel retrátil onde o usuário marca/desmarca chips de tecnologias (ex: `Windows`, `Nginx`, `PostgreSQL`, `Fortinet`, `Linux`, `Docker`), adiciona novas via campo de texto (salvo em `localStorage`) e tem um botão **"Desmarcar tudo"**.
- **Ordenação e Badges dos Cards:**
  - Ordenar sempre exibindo **primeiro** os CVEs que afetam alguma tecnologia selecionada (do mais recente para o mais antigo), seguidos pelos demais CVEs (também do mais recente para o mais antigo).
  - Exibir o selo da tecnologia afetada (ex: `Afeta: Windows`) **ao lado do vetor de ataque** no card quando houver match com as tecnologias selecionadas.
- **Filtros do Feed:**
  - Busca por texto/ID.
  - Gravidade: `"Todos"`, `"Crítico"`, `"Alto"`, `"Médio"`, `"Baixo"`.
  - Tipo de Ataque: `"Todos"`, `"Ataque a Servidor / RCE"`, `"Engenharia Social / Client-Side"`, `"Injeção de Dados"`, `"Quebra de Acesso / Autenticação"`, `"Configuração Incorreta"`.
- **Dossiê Unificado (Ao abrir um CVE):** Deve seguir exatamente esta ordem vertical:
  1. **Produtos Afetados (CPE):** Destacando primeiro as tecnologias que batem com o inventário selecionado, seguidas pelos demais sistemas/versões.
  2. **Resumo do CVE:** Explicação corporativa clara, nota CVSS e vetor de ataque.
  3. **Como Resolver (1 a 2 passos):** Solução definitiva (Patch) e/ou contorno temporário (Mitigação).
  4. **Estudo da Falha (CWE + CAPEC):** Causa raiz (CWE) conectada aos padrões de ataque (CAPEC).
  5. **Links Confiáveis:** Referências oficiais.
  6. **Botão Interno "Tirar dúvidas com Tutor IA":** Abre o chat lateral (Desktop) ou tela cheia (Mobile) já contextualizado no CVE aberto.
- **Chat Tutor IA:** Stateless (histórico mantido apenas na memória da sessão do navegador, sem banco de dados).

## 5. Padrões de Código
- Todo texto visível ao usuário deve estar em Português (Brasil).
- Código modular, funções pequenas e compatível com hospedagem Node.js compartilhada.
