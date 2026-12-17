const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CACHE_TTL_MS = 60 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 10000;

let cachedIds = null;
let expiresAt = 0;
let pendingRequest = null;

export async function getKevCveIds() {
  if (cachedIds && Date.now() < expiresAt) return cachedIds;
  if (pendingRequest) return pendingRequest;

  pendingRequest = fetchCatalog()
    .then((ids) => {
      cachedIds = ids;
      expiresAt = Date.now() + CACHE_TTL_MS;
      return ids;
    })
    .catch((error) => {
      console.warn(`Não foi possível atualizar o catálogo CISA KEV: ${error.message}`);
      expiresAt = Date.now() + 60 * 1000;
      return cachedIds ?? new Set();
    })
    .finally(() => {
      pendingRequest = null;
    });

  return pendingRequest;
}

async function fetchCatalog() {
  const response = await fetch(KEV_URL, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  if (!response.ok) throw new Error(`CISA respondeu com HTTP ${response.status}.`);
  const catalog = await response.json();
  if (!Array.isArray(catalog.vulnerabilities)) {
    throw new Error('O formato do catálogo CISA KEV é inválido.');
  }
  return new Set(
    catalog.vulnerabilities
      .map(({ cveID }) => cveID?.toUpperCase())
      .filter(Boolean),
  );
}
