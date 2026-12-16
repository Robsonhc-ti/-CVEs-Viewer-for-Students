# Diretrizes do Projeto: CVE Enterprise & Study Monitor

## 1. Visão Geral
Aplicação web responsiva (Mobile-First e Desktop) em Português (Brasil) com tom corporativo e profissional por padrão, unindo **Gestão Prática de Vulnerabilidades** com **Estudo Didático de Cibersegurança** (conectando `CVE → CPE → CWE → CAPEC`).

## 2. Stack e Fase Atual
- **Backend:** Node.js (`"type": "module"`) com Express.
- **Frontend:** HTML5 semântico, CSS3 moderno (variáveis CSS, Grid/Flexbox, sem frameworks externos) e Vanilla JavaScript (ES Modules).
- **Fase Atual:** Front-end funcional completo + rotas locais no Express servindo dados simulados (`src/data/mockCves.js` e resposta simulada do Tutor IA). **Não conectar PostgreSQL nem APIs externas (NVD/Gemini) nesta etapa**, mas manter os serviços isolados em `src/services/` para fácil integração futura.

## 3. Identidade Visual (Dark Mode Limpo)
- **Fundo Principal:** `#0F172A` | **Superfície de Cards:** `#1E293B` | **Bordas:** `#334155`
- **Texto Principal:** `#F8FAFC` | **Texto Secundário:** `#94A3B8`
- **Tipografia:** `'Inter'` para textos gerais; `'JetBrains Mono'` para IDs técnicos (`CVE`, `CWE`, `CAPEC`, `CPE`).
- **Badges de Status:**
  - Crítico: `#EF4444` | Alto: `#F97316` | Médio: `#EAB308` | Baixo: `#3B82F6`
  - Zero-Day / Exploração Ativa: `#A855F7`
  - Tecnologia Afetada (Match Inventário): `#10B981`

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
