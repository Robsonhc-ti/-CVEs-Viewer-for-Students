# CVE Study Monitor

Aplicação local para monitoramento didático de vulnerabilidades, conectando CVE, produtos afetados (CPE), fraquezas (CWE) e padrões de ataque (CAPEC).

## Executar localmente

1. Instale uma versão LTS do Node.js.
2. Copie `.env.example` para `.env` e ajuste `PORT` se necessário.
3. Instale as dependências com `npm install`.
4. Inicie o servidor com `npm start` e abra `http://localhost:3000`.

O projeto usa dados demonstrativos em `src/data/mockCves.js`; não consulta banco de dados nem serviços externos. Confirme versões, impacto e recomendações nos avisos oficiais antes de usar os dados para decisões operacionais.

## Rotas locais

- `GET /api/cves`: lista os CVEs demonstrativos; aceita `search`, `severity` e `attackType` como filtros opcionais.
- `POST /api/tutor/chat`: recebe `cveId`, `message` e `history` e retorna uma explicação simulada contextual.

O histórico do tutor existe somente na memória da sessão do navegador.