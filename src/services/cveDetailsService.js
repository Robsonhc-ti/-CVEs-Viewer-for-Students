import { generateCveDetails, isGeminiConfigured } from './geminiService.js';
import { getCachedStudy, getCachedVulnerabilityTexts, saveStudy, saveVulnerabilities } from '../config/database.js';

const detailsCache = new Map();

export async function getCveDetails(cve) {
  const savedDetails = await getCachedStudy(cve.id);
  if (savedDetails) {
    const details = { ...savedDetails, cweTitle: cve.cwe?.title ?? 'Fraqueza reportada pela NVD' };
    detailsCache.set(cve.id, details);
    return details;
  }
  if (detailsCache.has(cve.id)) return detailsCache.get(cve.id);

  let details;
  let generatedByGemini = false;
  try {
    details = validateDetails(await generateCveDetails(cve), cve);
    generatedByGemini = true;
  } catch (error) {
    const source = isGeminiConfigured() ? 'Gemini' : 'Gemini (chave ausente)';
    console.warn(`${source} indisponível para ${cve.id}; usando detalhes locais: ${error.message}`);
    details = createFallbackDetails(cve);
  }

  detailsCache.set(cve.id, details);
  if (generatedByGemini) {
    const savedCveTexts = await getCachedVulnerabilityTexts([cve.id]);
    if (!savedCveTexts.has(cve.id.toUpperCase())) {
      await saveVulnerabilities([{
        ...cve,
        description: details.resumoTraduzido,
        resumo: details.resumoTraduzido,
      }]);
    }
    await saveStudy(cve.id, details);
  }
  return details;
}

function validateDetails(value, cve) {
  if (!value || typeof value !== 'object') throw new TypeError('O dossiê do Gemini não é um objeto.');
  if (typeof value.resumoTraduzido !== 'string' || !value.resumoTraduzido.trim()) {
    throw new TypeError('O resumo traduzido do Gemini está ausente.');
  }
  if (typeof value.cweExplicacao !== 'string' || !value.cweExplicacao.trim()) {
    throw new TypeError('A explicação CWE do Gemini está ausente.');
  }
  if (!Array.isArray(value.solucoes) || value.solucoes.length < 1 || value.solucoes.length > 2) {
    throw new TypeError('O Gemini deve retornar uma ou duas soluções.');
  }
  if (!Array.isArray(value.capecs) || value.capecs.length > 3) {
    throw new TypeError('A lista CAPEC do Gemini é inválida.');
  }

  const solucoes = value.solucoes.map((solution) => {
    if (!solution || typeof solution.title !== 'string' || typeof solution.description !== 'string') {
      throw new TypeError('Uma solução do Gemini possui campos inválidos.');
    }
    const type = solution.type === 'Mitigação' ? 'Mitigação' : 'Patch';
    return { type, title: solution.title, description: solution.description };
  });
  const capecs = value.capecs.map((capec) => {
    if (!capec || typeof capec.id !== 'string' || typeof capec.title !== 'string' || typeof capec.description !== 'string') {
      throw new TypeError('Um padrão CAPEC do Gemini possui campos inválidos.');
    }
    return { id: capec.id, title: capec.title, description: capec.description };
  });

  return {
    resumoTraduzido: value.resumoTraduzido,
    solucoes,
    cweExplicacao: value.cweExplicacao,
    capecs,
    cweTitle: cve.cwe.title,
  };
}

function createFallbackDetails(cve) {
  return {
    resumoTraduzido: cve.description,
    solucoes: cve.solucoes?.length
      ? cve.solucoes.slice(0, 2)
      : [{
          type: 'Patch',
          title: 'Consulte o aviso oficial do fabricante',
          description: 'Verifique a versão afetada e aplique a correção indicada pelo fornecedor antes de considerar a vulnerabilidade resolvida.',
        }],
    cweExplicacao:
      cve.cwe?.description ??
      'A NVD associa esta vulnerabilidade a uma fraqueza CWE. Consulte a classificação oficial e o aviso do fornecedor para confirmar a causa.',
    capecs: cve.capecs ?? [],
    cweTitle: cve.cwe?.title ?? 'Fraqueza reportada pela NVD',
  };
}
