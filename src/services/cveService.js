import { mockCves } from '../data/mockCves.js';
import { getCachedVulnerabilityTexts, saveVulnerabilities } from '../config/database.js';
import { normalizeNvdCve } from './classifierService.js';
import { requiresFeedTranslation, traduzirLoteCves } from './geminiService.js';
import { getKevCveIds } from './kevService.js';

const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const CACHE_TTL_MS = 15 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 25000;

let cachedCves = null;
let cacheExpiresAt = 0;
let pendingRefresh = null;

export async function listCves(filters = {}) {
  const cves = await getRecentCves();
  const search = normalize(filters.search ?? '');
  const severity = filters.severity ?? 'Todos';
  const attackType = filters.attackType ?? 'Todos';

  return cves.filter((cve) => {
    const matchesSearch =
      !search ||
      normalize(
        [
          cve.id,
          cve.title,
          cve.description,
          cve.sourceDescription,
          cve.attackType,
          ...cve.cpes.map(({ technology, product }) => `${technology} ${product}`),
        ].join(' '),
      ).includes(search);

    return (
      matchesSearch &&
      (severity === 'Todos' || cve.severity === severity) &&
      (attackType === 'Todos' || cve.attackType === attackType)
    );
  });
}

export async function getCveById(id) {
  const normalizedId = String(id).toUpperCase();
  const current = await getRecentCves();
  const recent = current.find((cve) => cve.id === normalizedId);
  if (recent) return recent;

  const mock = mockCves.find((cve) => cve.id.toUpperCase() === normalizedId);
  if (mock) return mock;
  if (!/^CVE-\d{4}-\d{4,}$/.test(normalizedId)) return null;

  try {
    const data = await fetchNvd({ cveId: normalizedId });
    const item = data.vulnerabilities?.[0];
    if (!item) return null;
    return normalizeNvdCve(item, await getKevCveIds());
  } catch (error) {
    console.error(`Não foi possível buscar ${normalizedId} na NVD:`, error);
    return null;
  }
}

async function getRecentCves() {
  if (cachedCves && Date.now() < cacheExpiresAt) return cachedCves;
  if (pendingRefresh) return pendingRefresh;

  pendingRefresh = refreshRecentCves()
    .then((cves) => {
      cachedCves = cves;
      cacheExpiresAt = Date.now() + CACHE_TTL_MS;
      return cves;
    })
    .finally(() => {
      pendingRefresh = null;
    });

  return pendingRefresh;
}

async function refreshRecentCves() {
  let cves;
  try {
    const [data, kevIds] = await Promise.all([fetchNvd(), getKevCveIds()]);
    cves = (data.vulnerabilities ?? [])
      .map((item) => normalizeNvdCve(item, kevIds))
      .sort((first, second) => second.date.localeCompare(first.date));
  } catch (error) {
    console.error('Falha ao consultar a NVD; usando dados simulados:', error);
    cves = [...mockCves].sort((first, second) => second.date.localeCompare(first.date));
  }

  const savedTexts = await getCachedVulnerabilityTexts(cves.map(({ id }) => id));
  const untranslated = cves.filter(({ id }) => !savedTexts.has(id.toUpperCase()));
  const translated = await traduzirLoteCves(untranslated);
  const translatedById = new Map(translated.map((cve) => [cve.id.toUpperCase(), cve]));

  const readyCves = cves.map((cve) => {
    const saved = savedTexts.get(cve.id.toUpperCase());
    if (saved) {
      return {
        ...cve,
        title: saved.titulo,
        titulo: saved.titulo,
        description: saved.resumo,
        resumo: saved.resumo,
      };
    }
    return translatedById.get(cve.id.toUpperCase()) ?? cve;
  });

  await saveVulnerabilities(readyCves.filter((cve) => !requiresFeedTranslation(cve)));
  return readyCves;
}

async function fetchNvd(extraParams = {}) {
  const now = new Date();
  const start = new Date(now.getTime() - 5 * 24 * 60 * 60 * 1000);
  const url = new URL(NVD_URL);
  url.searchParams.set('resultsPerPage', '30');

  if (!extraParams.cveId) {
    url.searchParams.set('pubStartDate', formatNvdDate(start));
    url.searchParams.set('pubEndDate', formatNvdDate(now));
  }
  for (const [key, value] of Object.entries(extraParams)) {
    url.searchParams.set(key, value);
  }

  const headers = {
    Accept: 'application/json',
    'User-Agent': 'cve-study-monitor/1.0',
  };
  if (process.env.NVD_API_KEY?.trim()) headers.apiKey = process.env.NVD_API_KEY.trim();

  const response = await fetch(url, {
    headers,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!response.ok) throw new Error(`NVD respondeu com HTTP ${response.status}.`);
  const data = await response.json();
  if (!Array.isArray(data.vulnerabilities)) {
    throw new Error('A resposta da NVD não contém uma lista de vulnerabilidades.');
  }
  return data;
}

function formatNvdDate(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, '.000Z');
}

function normalize(value) {
  return String(value)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}
