import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getCachedStudy,
  getCachedVulnerabilityTexts,
  initDatabase,
  isDatabaseAvailable,
  saveStudy,
  saveVulnerabilities,
} from '../src/config/database.js';

test('continua em memória quando DATABASE_URL não está configurada', async () => {
  const previousUrl = process.env.DATABASE_URL;
  const previousWarn = console.warn;
  process.env.DATABASE_URL = '';
  console.warn = () => {};

  try {
    assert.equal(await initDatabase(), false);
    assert.equal(isDatabaseAvailable(), false);
    assert.equal((await getCachedVulnerabilityTexts(['CVE-2025-12345'])).size, 0);
    assert.equal(await getCachedStudy('CVE-2025-12345'), null);
    assert.equal(await saveVulnerabilities([]), false);
    assert.equal(await saveStudy('CVE-2025-12345', {}), false);
  } finally {
    console.warn = previousWarn;
    if (previousUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = previousUrl;
  }
});
