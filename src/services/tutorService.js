import { getCveDetails } from './cveDetailsService.js';
import { generateTutorAnswer, isGeminiConfigured } from './geminiService.js';

const MAX_HISTORY_MESSAGES = 12;

export async function createTutorReply({ cve, message, history = [] }) {
  const recentHistory = sanitizeHistory(history, message);
  const details = await getCveDetails(cve);

  if (!isGeminiConfigured()) {
    console.warn('GEMINI_API_KEY não está configurada; respondendo ao tutor com conteúdo local.');
    return { message: createLocalReply({ cve: { ...cve, solucoes: details.solucoes, capecs: details.capecs }, message, history: recentHistory }) };
  }

  try {
    const answer = await generateTutorAnswer({ cve, details, message, history: recentHistory });
    if (typeof answer !== 'string' || !answer.trim()) {
      throw new Error('O Gemini retornou uma resposta vazia.');
    }
    return { message: answer };
  } catch (error) {
    console.warn(`Falha no Gemini para ${cve.id} após retries/fallback disponíveis; usando resposta local: ${error.message}`);
    return { message: createLocalReply({ cve: { ...cve, solucoes: details.solucoes, capecs: details.capecs }, message, history: recentHistory }) };
  }
}

function sanitizeHistory(history, currentMessage) {
  return history
    .filter((entry) => entry && ['user', 'assistant'].includes(entry.role) && typeof entry.content === 'string')
    .slice(-MAX_HISTORY_MESSAGES)
    .filter((entry, index, entries) => !(index === entries.length - 1 && entry.role === 'user' && entry.content === currentMessage))
    .map(({ role, content }) => ({ role, content: content.slice(0, 2000) }));
}

function createLocalReply({ cve, message, history }) {
  const lowerQuestion = message.trim().toLocaleLowerCase('pt-BR');
  const cwe = cve.cwe;
  const capec = cve.capecs?.[0];
  const product = cve.cpes?.[0];

  let explanation;
  if (/resolver|corrigir|mitigar|patch|atualiz/.test(lowerQuestion)) {
    explanation = `Para tratar a ${cve.id}, priorize: ${cve.solucoes
      .map((solution, index) => `${index + 1}) ${solution.title}: ${solution.description}`)
      .join(' ')} Consulte os links confiáveis do dossiê para confirmar as versões aplicáveis ao seu ambiente.`;
  } else if (/cwe|causa|fraqueza/.test(lowerQuestion)) {
    explanation = `${cwe.id} (${cwe.title}) descreve a causa técnica relacionada a esta falha: ${cwe.description} No caso de ${cve.id}, o produto de referência é ${product?.product ?? 'o produto afetado'}.`;
  } else if (/capec|ataque|explor/.test(lowerQuestion)) {
    explanation = capec
      ? `${capec.id} (${capec.title}) ajuda a entender o padrão de ataque: ${capec.description} A classificação deste caso é “${cve.attackType}”, com vetor ${cve.attackVector}.`
      : `A categoria deste caso é “${cve.attackType}”, com vetor ${cve.attackVector}. Consulte os avisos oficiais para detalhes sobre padrões de ataque específicos.`;
  } else if (/cpe|produto|vers[aã]o|afet/.test(lowerQuestion)) {
    explanation = `O dossiê lista ${cve.cpes.length} combinações de produto e versão associadas. ${product ? `A primeira é ${product.technology} — ${product.product}, ${product.version}.` : ''} Compare o inventário e confirme o escopo nos avisos oficiais antes de tomar decisões.`;
  } else {
    explanation = `${cve.id} (${cve.title}) tem gravidade ${cve.severity} e nota CVSS ${cve.cvss ?? 'não disponível'}. A falha está relacionada a ${cwe.id} (${cwe.title}) e é classificada como “${cve.attackType}”. ${capec ? `O padrão de ataque associado é ${capec.id} (${capec.title}).` : ''}`;
  }

  return `${explanation}\n\n${history.length ? 'Considerei o contexto recente desta conversa. ' : ''}Esta explicação é didática. Confirme versões e recomendações nos avisos oficiais antes de agir.`;
}
