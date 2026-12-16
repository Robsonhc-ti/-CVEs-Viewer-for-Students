const MAX_HISTORY_MESSAGES = 12;

export function createTutorReply({ cve, message, history = [] }) {
  const previousMessages = history
    .filter((entry) => entry && ['user', 'assistant'].includes(entry.role) && typeof entry.content === 'string')
    .slice(-MAX_HISTORY_MESSAGES);
  const question = message.trim();
  const lowerQuestion = question.toLocaleLowerCase('pt-BR');
  const cwe = cve.cwe;
  const capec = cve.capecs[0];
  const product = cve.cpes[0];

  let explanation;
  if (/resolver|corrigir|mitigar|patch|atualiz/.test(lowerQuestion)) {
    explanation = `Para tratar a ${cve.id}, priorize: ${cve.solucoes
      .map((solution, index) => `${index + 1}) ${solution.title}: ${solution.description}`)
      .join(' ')} Consulte os links confiáveis do dossiê para confirmar as versões aplicáveis ao seu ambiente.`;
  } else if (/cwe|causa|fraqueza/.test(lowerQuestion)) {
    explanation = `${cve.cwe.id} (${cwe.title}) descreve a causa técnica relacionada a esta falha: ${cwe.description} No caso de ${cve.id}, o produto de referência é ${product.product}.`;
  } else if (/capec|ataque|explor/.test(lowerQuestion)) {
    explanation = `${capec.id} (${capec.title}) ajuda a entender o padrão de ataque: ${capec.description} A classificação deste caso é “${cve.attackType}”, com vetor ${cve.attackVector}.`;
  } else if (/cpe|produto|vers[aã]o|afet/.test(lowerQuestion)) {
    explanation = `O dossiê lista ${cve.cpes.length} combinações de produto e versão associadas como exemplo. A primeira é ${product.technology} — ${product.product}, ${product.version}. Compare o inventário e confirme o escopo nos avisos oficiais antes de tomar decisões.`;
  } else {
    explanation = `${cve.id} (${cve.title}) tem gravidade ${cve.severity} e nota CVSS ${cve.cvss}. A falha está relacionada a ${cwe.id} (${cwe.title}) e é classificada como “${cve.attackType}”. O padrão de ataque associado é ${capec.id} (${capec.title}).`;
  }

  return {
    message: `${explanation}\n\n${previousMessages.length ? 'Considerei o contexto recente desta conversa. ' : ''}Esta explicação é didática e usa os dados simulados do projeto; valide sempre as versões e recomendações nos avisos oficiais.`,
  };
}
