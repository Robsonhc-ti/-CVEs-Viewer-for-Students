const ATTACK_TYPES = {
  server: 'Ataque a Servidor / RCE',
  social: 'Engenharia Social / Client-Side',
  injection: 'Injeção de Dados',
  access: 'Quebra de Acesso / Autenticação',
  configuration: 'Configuração Incorreta',
};

const ACCESS_CWES = new Set(['CWE-255', 'CWE-256', 'CWE-257', 'CWE-258', 'CWE-259', 'CWE-260', 'CWE-261', 'CWE-262', 'CWE-263', 'CWE-266', 'CWE-269', 'CWE-284', 'CWE-285', 'CWE-287', 'CWE-290', 'CWE-294', 'CWE-306', 'CWE-522', 'CWE-521', 'CWE-862', 'CWE-863', 'CWE-798']);
const INJECTION_CWES = new Set(['CWE-74', 'CWE-75', 'CWE-77', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-90', 'CWE-91', 'CWE-94', 'CWE-95', 'CWE-116', 'CWE-117', 'CWE-470', 'CWE-917']);
const SOCIAL_CWES = new Set(['CWE-352', 'CWE-451', 'CWE-494', 'CWE-601', 'CWE-829', 'CWE-1021']);
const CONFIGURATION_CWES = new Set(['CWE-16', 'CWE-2', 'CWE-668', 'CWE-1189', 'CWE-1327']);
const MEMORY_CWES = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-123', 'CWE-124', 'CWE-125', 'CWE-787', 'CWE-190', 'CWE-416', 'CWE-476']);

const CVSS_VECTOR_LABELS = {
  AV: { N: 'Via Rede', A: 'Via Rede Adjacente', L: 'Local', P: 'Acesso Físico' },
  PR: { N: 'Sem Autenticação', L: 'Privilégios Baixos', H: 'Privilégios Altos' },
  UI: { N: 'Sem Interação do Usuário', R: 'Requer Interação do Usuário' },
};

export function normalizeNvdCve(item, kevIds = new Set()) {
  const cve = item?.cve ?? item;
  if (!cve || typeof cve.id !== 'string') {
    throw new TypeError('O item informado não contém um identificador CVE válido.');
  }

  const metrics = extractCvss(cve.metrics);
  const weaknesses = extractWeaknesses(cve.weaknesses);
  const sourceDescription = getNvdDescription(cve.descriptions);
  const cpes = extractCpes(cve.configurations);
  if (!cpes.length) {
    const product = extractProductFromDescription(sourceDescription);
    if (product) {
      cpes.push({
        technology: mapTechnology('', product, 'a'),
        product,
        version: 'Versão não especificada',
        cpe: null,
        criteria: null,
        inferredFromDescription: true,
      });
    }
  }
  const products = [...new Set(cpes.map(({ product }) => product).filter(Boolean))];
  const primaryProduct = products[0] ?? '';
  const attackType = classifyAttack({
    cweIds: weaknesses.map(({ id }) => id),
    vector: metrics.vector,
    description: sourceDescription,
    severity: metrics.severity,
  });
  const id = cve.id.toUpperCase();
  const exploited = kevIds.has(id);
  const cleanDescription = cleanNvdDescription(sourceDescription);
  const title = primaryProduct
    ? `${primaryProduct} — ${attackType}`
    : cleanDescription.slice(0, 80) || id;

  return {
    id,
    date: (cve.published ?? cve.lastModified ?? '').slice(0, 10),
    title,
    titulo: title,
    severity: metrics.severity,
    cvss: metrics.score,
    cvssVector: metrics.vector,
    attackVector: formatAttackVector(metrics.vector),
    attackType,
    tipoAtaque: attackType,
    exploited,
    exploracaoAtiva: exploited,
    description: cleanDescription,
    resumo: cleanDescription,
    sourceDescription,
    cpes,
    solucoes: [],
    cwe: weaknesses[0] ?? {
      id: 'CWE-N/A',
      title: 'Fraqueza não especificada pela NVD',
      description: 'Consulte a análise do fabricante para obter detalhes sobre a causa técnica.',
    },
    cweIds: weaknesses.map(({ id: cweId }) => cweId),
    capecs: [],
    linksConfiaveis: extractReferences(cve.references, id),
  };
}

export function classifyAttack({ cweIds = [], vector = '', description = '', severity = 'Baixo' }) {
  const ids = new Set(cweIds);
  const normalizedDescription = description.toLocaleLowerCase('en');

  if (hasAny(ids, ACCESS_CWES)) return ATTACK_TYPES.access;
  const requiresInteraction = /(?:^|\/)UI:R(?:\/|$)/.test(vector);
  if (
    hasAny(ids, SOCIAL_CWES) ||
    (requiresInteraction && /\b(browser|client-side|document|email|office|phishing|web page)\b/.test(normalizedDescription))
  ) {
    return ATTACK_TYPES.social;
  }
  if (hasAny(ids, INJECTION_CWES)) return ATTACK_TYPES.injection;
  if (hasAny(ids, CONFIGURATION_CWES) || /\b(misconfiguration|configuration error|default configuration)\b/.test(normalizedDescription)) {
    return ATTACK_TYPES.configuration;
  }

  if (
    hasAny(ids, MEMORY_CWES) &&
    /(?:^|\/)AV:N(?:\/|$)/.test(vector)
  ) {
    return ATTACK_TYPES.server;
  }
  if (requiresInteraction) return ATTACK_TYPES.social;
  if (/(?:^|\/)AV:N(?:\/|$)/.test(vector) && severity === 'Crítico') return ATTACK_TYPES.server;
  return ATTACK_TYPES.configuration;
}

export function extractCvss(metrics = {}) {
  const metric =
    metrics.cvssMetricV31?.find(({ type }) => type === 'Primary') ??
    metrics.cvssMetricV31?.[0] ??
    metrics.cvssMetricV30?.find(({ type }) => type === 'Primary') ??
    metrics.cvssMetricV30?.[0] ??
    metrics.cvssMetricV2?.find(({ type }) => type === 'Primary') ??
    metrics.cvssMetricV2?.[0];
  const data = metric?.cvssData;
  const score = typeof data?.baseScore === 'number' ? data.baseScore : null;
  const severity = normalizeSeverity(data?.baseSeverity ?? metric?.baseSeverity, score);

  return {
    score,
    severity,
    vector: data?.vectorString ?? '',
    version: data?.version ?? null,
  };
}

export function formatAttackVector(vectorString = '') {
  if (!vectorString) return 'Vetor não informado';
  const parts = vectorString.split('/');
  const labels = [];

  for (const [metric, values] of Object.entries(CVSS_VECTOR_LABELS)) {
    const value = parts.find((part) => part.startsWith(`${metric}:`))?.slice(3);
    if (value && values[value]) labels.push(values[value]);
  }

  return labels.length ? labels.join(' • ') : 'Vetor CVSS v3 informado';
}

export function extractCpes(configurations = []) {
  const results = [];
  const seen = new Set();

  function visit(node) {
    if (!node || typeof node !== 'object') return;
    for (const match of node.cpeMatch ?? []) {
      if (match.vulnerable === false || typeof match.criteria !== 'string' || seen.has(match.criteria)) continue;
      const parsed = parseCpe(match.criteria, match);
      if (parsed) {
        seen.add(match.criteria);
        results.push(parsed);
      }
    }
    for (const child of node.nodes ?? []) visit(child);
    for (const child of node.children ?? []) visit(child);
  }

  for (const configuration of configurations) visit(configuration);
  return results;
}

function parseCpe(criteria, match) {
  const parts = criteria.split(':');
  if (parts.length < 6 || !criteria.startsWith('cpe:2.3:')) return null;

  const part = parts[2];
  const vendor = humanizeCpeTerm(parts[3]);
  const product = humanizeCpeTerm(parts[4]);
  const version = humanizeVersion(parts[5], match);
  return {
    technology: mapTechnology(vendor, product, part),
    product: product || vendor || 'Produto não especificado',
    version,
    cpe: criteria,
    criteria,
  };
}

function mapTechnology(vendor, product, part) {
  const value = `${vendor} ${product}`.toLocaleLowerCase('pt-BR');
  if (/fortinet|fortios|fortiproxy/.test(value)) return 'Fortinet';
  if (/microsoft.*windows|windows/.test(value)) return 'Windows';
  if (/nginx/.test(value)) return 'Nginx';
  if (/postgresql/.test(value)) return 'PostgreSQL';
  if (/docker/.test(value)) return 'Docker';
  if (/linux/.test(value)) return 'Linux';
  if (/^(a|o|h)$/.test(part)) return product || vendor;
  return product || vendor || 'Tecnologia não especificada';
}

function humanizeCpeTerm(term = '') {
  if (term === '*' || term === '-') return '';
  return term.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
}

function humanizeVersion(version, match) {
  const exact = version && version !== '*' && version !== '-' ? version : '';
  const range = [];
  if (match.versionStartIncluding) range.push(`a partir de ${match.versionStartIncluding}`);
  else if (match.versionStartExcluding) range.push(`após ${match.versionStartExcluding}`);
  if (match.versionEndIncluding) range.push(`até ${match.versionEndIncluding}`);
  else if (match.versionEndExcluding) range.push(`antes de ${match.versionEndExcluding}`);
  return [exact, ...range].join(' · ') || 'Versões correspondentes ao CPE';
}

function extractProductFromDescription(description) {
  const text = cleanNvdDescription(description);
  if (!text) return '';

  const end = String.raw`(?=\s+(?:before|through|prior to|up to|which|that|when|where|allows?|allowed|can|could|may|enables?|enabled|permits?|permitted|is|are|has|have)\b|[,;.!?]|$)`;
  const patterns = [
    new RegExp(String.raw`\bfound\s+in\s+(.+?)${end}`, 'i'),
    new RegExp(String.raw`\baffecting\s+(.+?)${end}`, 'i'),
    new RegExp(String.raw`\b(?:vulnerability|issue|bug|flaw|problem|defect|error)\b(?:\s+\w+){0,3}?\s+in\s+(.+?)${end}`, 'i'),
    new RegExp(String.raw`\bin\s+(.+?)${end}`, 'i'),
  ];

  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (!match) continue;
    const product = match[1]
      .replace(/^(?:the|a|an)\s+/i, '')
      .replace(/\s+(?:software|application|library)$/i, '')
      .replace(/\s+versions?$/i, '')
      .trim();
    if (product && product.length <= 120) return product;
  }
  return '';
}

function cleanNvdDescription(description) {
  return String(description ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractWeaknesses(weaknesses = []) {
  const entries = [];
  const seen = new Set();
  for (const weakness of weaknesses) {
    for (const description of weakness.description ?? []) {
      const match = description.value?.match(/CWE-\d+/i);
      if (!match) continue;
      const id = match[0].toUpperCase();
      if (seen.has(id)) continue;
      seen.add(id);
      entries.push({
        id,
        title: description.value === id ? 'Fraqueza identificada pela NVD' : description.value,
        description: `${id} foi associado a este CVE pela NVD. Consulte a análise detalhada da fraqueza no dossiê.`,
      });
    }
  }
  return entries;
}

function extractReferences(references = [], cveId) {
  const official = references
    .filter(({ url }) => typeof url === 'string' && /^https?:\/\//i.test(url))
    .slice(0, 8)
    .map(({ url }) => ({
      label: safeHostLabel(url),
      url,
    }));
  const nvdUrl = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`;
  if (!official.some(({ url }) => url === nvdUrl)) {
    official.unshift({ label: 'Registro CVE na NVD', url: nvdUrl });
  }
  return official;
}

function safeHostLabel(url) {
  try {
    return `Referência oficial — ${new URL(url).hostname}`;
  } catch {
    return 'Referência oficial';
  }
}

function getNvdDescription(descriptions = []) {
  return (
    descriptions.find(({ lang }) => lang === 'pt')?.value ??
    descriptions.find(({ lang }) => lang === 'en')?.value ??
    descriptions.find(({ lang }) => typeof lang === 'string' && lang.toLowerCase().startsWith('pt-'))?.value ??
    descriptions.find(({ lang }) => typeof lang === 'string' && lang.toLowerCase().startsWith('en-'))?.value ??
    descriptions[0]?.value ??
    ''
  );
}

function normalizeSeverity(severity, score) {
  const value = String(severity ?? '').toUpperCase();
  if (value === 'CRITICAL') return 'Crítico';
  if (value === 'HIGH') return 'Alto';
  if (value === 'MEDIUM') return 'Médio';
  if (value === 'LOW') return 'Baixo';
  if (score === null) return 'Baixo';
  if (score >= 9) return 'Crítico';
  if (score >= 7) return 'Alto';
  if (score >= 4) return 'Médio';
  return 'Baixo';
}

function hasAny(actual, expected) {
  for (const value of actual) if (expected.has(value)) return true;
  return false;
}

export const attackTypeCategories = Object.freeze({ ...ATTACK_TYPES });
