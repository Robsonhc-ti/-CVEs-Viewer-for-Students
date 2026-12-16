import 'dotenv/config';
import express from 'express';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { listCves, getCveById } from './services/cveService.js';
import { createTutorReply } from './services/tutorService.js';

const app = express();
const port = Number(process.env.PORT) || 3000;
const currentDirectory = dirname(fileURLToPath(import.meta.url));
const publicDirectory = join(currentDirectory, '..', 'public');
const attackTypes = new Set([
  'Ataque a Servidor / RCE',
  'Engenharia Social / Client-Side',
  'Injeção de Dados',
  'Quebra de Acesso / Autenticação',
  'Configuração Incorreta',
]);
const severities = new Set(['Todos', 'Crítico', 'Alto', 'Médio', 'Baixo']);

app.use(express.json({ limit: '32kb' }));
app.use(express.static(publicDirectory));

app.get('/api/cves', (request, response) => {
  const { search = '', severity = 'Todos', attackType = 'Todos' } = request.query;

  if (typeof search !== 'string' || typeof severity !== 'string' || typeof attackType !== 'string') {
    return response.status(400).json({ error: 'Os filtros informados são inválidos.' });
  }

  if (!severities.has(severity) || (attackType !== 'Todos' && !attackTypes.has(attackType))) {
    return response.status(400).json({ error: 'Gravidade ou tipo de ataque inválido.' });
  }

  return response.json({ data: listCves({ search, severity, attackType }) });
});

app.post('/api/tutor/chat', (request, response) => {
  const { cveId, message, history = [] } = request.body ?? {};

  if (typeof cveId !== 'string' || typeof message !== 'string' || !message.trim()) {
    return response.status(400).json({ error: 'Informe o CVE e uma mensagem válida.' });
  }

  if (message.length > 2000 || !Array.isArray(history) || history.length > 30) {
    return response.status(400).json({ error: 'A mensagem ou o histórico excede o limite permitido.' });
  }

  const cve = getCveById(cveId);
  if (!cve) {
    return response.status(404).json({ error: 'O CVE informado não foi encontrado.' });
  }

  return response.json(createTutorReply({ cve, message, history }));
});

app.use((error, request, response, next) => {
  if (error instanceof SyntaxError && 'body' in error) {
    return response.status(400).json({ error: 'O corpo da solicitação não contém JSON válido.' });
  }
  if (error.type === 'entity.too.large') {
    return response.status(413).json({ error: 'O corpo da solicitação excede o limite permitido.' });
  }
  return next(error);
});

app.listen(port, () => {
  console.log(`Servidor disponível em http://localhost:${port}`);
});
