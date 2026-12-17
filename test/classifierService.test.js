import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyAttack, formatAttackVector, normalizeNvdCve } from '../src/services/classifierService.js';

test('normaliza CVSS v3.1, vetor, CPE original e presença na CISA KEV', () => {
  const cve = normalizeNvdCve({
    cve: {
      id: 'CVE-2025-12345',
      published: '2025-04-01T10:00:00.000',
      descriptions: [{ lang: 'en', value: 'A remote memory write issue.' }],
      metrics: {
        cvssMetricV31: [{
          type: 'Primary',
          cvssData: {
            version: '3.1',
            baseScore: 9.8,
            baseSeverity: 'CRITICAL',
            vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          },
        }],
      },
      weaknesses: [{ description: [{ lang: 'en', value: 'CWE-787' }] }],
      configurations: [{
        nodes: [{
          cpeMatch: [{
            vulnerable: true,
            criteria: 'cpe:2.3:a:nginx:nginx:1.2.3:*:*:*:*:*:*:*',
          }],
        }],
      }],
      references: [],
    },
  }, new Set(['CVE-2025-12345']));

  assert.equal(cve.severity, 'Crítico');
  assert.equal(cve.cvss, 9.8);
  assert.equal(cve.attackVector, 'Via Rede • Sem Autenticação • Sem Interação do Usuário');
  assert.equal(cve.attackType, 'Ataque a Servidor / RCE');
  assert.equal(cve.exploracaoAtiva, true);
  assert.equal(cve.cpes[0].technology, 'Nginx');
  assert.equal(cve.cpes[0].cpe, 'cpe:2.3:a:nginx:nginx:1.2.3:*:*:*:*:*:*:*');
});

test('classifica os cinco tipos de ataque por CWE e vetor', () => {
  assert.equal(classifyAttack({ cweIds: ['CWE-287'] }), 'Quebra de Acesso / Autenticação');
  assert.equal(classifyAttack({ cweIds: ['CWE-89'] }), 'Injeção de Dados');
  assert.equal(classifyAttack({ cweIds: ['CWE-352'] }), 'Engenharia Social / Client-Side');
  assert.equal(classifyAttack({
    cweIds: ['CWE-94'],
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R',
    description: 'Opening a specially crafted document may execute code.',
  }), 'Engenharia Social / Client-Side');
  assert.equal(classifyAttack({ cweIds: ['CWE-16'] }), 'Configuração Incorreta');
  assert.equal(classifyAttack({ cweIds: ['CWE-787'], vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N' }), 'Ataque a Servidor / RCE');
});

test('usa CVSS v3.0 quando a resposta não contém v3.1', () => {
  const vector = formatAttackVector('CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N');
  assert.equal(vector, 'Local • Privilégios Baixos • Requer Interação do Usuário');
});
