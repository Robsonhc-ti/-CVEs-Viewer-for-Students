# CVE Study Monitor

Aplicação local para monitoramento didático de vulnerabilidades, conectando CVE, produtos afetados (CPE), fraquezas (CWE) e padrões de ataque (CAPEC).

## Executar localmente

1. Instale uma versão LTS do Node.js.
2. Copie `.env.example` para `.env`, ajuste `PORT` e configure `GEMINI_API_KEY` e `NVD_API_KEY` para habilitar as integrações.
3. Configure `DATABASE_URL` com a URL MySQL da hospedagem para habilitar persistência; sem essa variável, o aplicativo continua usando cache em memória.
4. Instale as dependências com `npm install`.
5. Inicie o servidor com `npm start` e abra `http://localhost:3000`.

O feed consulta a NVD 2.0 para CVEs publicados nos últimos cinco dias e cruza os resultados com o catálogo público CISA KEV. As respostas NVD ficam em cache por 15 minutos e o catálogo KEV por uma hora. Se a NVD estiver indisponível, a aplicação usa os dados demonstrativos de `src/data/mockCves.js`.

O Gemini (`gemini-3.5-flash-lite`), integrado pelo SDK oficial `@google/genai`, gera o resumo em Português, recomendações, explicação CWE, relações CAPEC e respostas contextuais do tutor. Sem chave ou diante de falha do serviço, o backend usa o conteúdo local e registra um aviso no console.

Com `DATABASE_URL` configurada, a inicialização cria `vulnerabilidades` e `estudos_ia`, persiste o feed e reutiliza estudos já gerados. Se o MySQL estiver indisponível, o servidor informa o problema e continua com cache em memória. Não há conexão com PostgreSQL. Confirme versões, impacto e recomendações nos avisos oficiais antes de decisões operacionais.

## Rotas locais

- `GET /api/cves`: lista os CVEs recentes da NVD (ou os dados simulados em fallback); aceita `search`, `severity` e `attackType` como filtros opcionais.
- `GET /api/cves/:id/detalhes`: retorna o dossiê enriquecido com resumo, soluções, CWE e CAPEC.
- `POST /api/tutor/chat`: recebe `cveId`, `message` e `history` e retorna uma resposta contextual do tutor.

O histórico do tutor existe somente na memória da sessão do navegador.