import test from 'node:test';
import assert from 'node:assert/strict';
import { traduzirLoteCves } from '../src/services/geminiService.js';

test('mantém o texto original do feed quando Gemini não está configurado', async () => {
  const previousKey = process.env.GEMINI_API_KEY;
  const previousWarn = console.warn;
  delete process.env.GEMINI_API_KEY;
  console.warn = () => {};

  const cve = {
    id: 'CVE-2025-12345',
    title: 'A vulnerability in Example Product',
    titulo: 'A vulnerability in Example Product',
    description: 'A vulnerability in Example Product allows remote attackers to execute code.',
    resumo: 'A vulnerability in Example Product allows remote attackers to execute code.',
  };

  try {
    const translated = await traduzirLoteCves([cve]);
    assert.deepEqual(translated, [cve]);
  } finally {
    console.warn = previousWarn;
    if (previousKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previousKey;
  }
});

test('não chama tradução para conteúdo já escrito em português', async () => {
  const previousKey = process.env.GEMINI_API_KEY;
  const previousWarn = console.warn;
  delete process.env.GEMINI_API_KEY;
  console.warn = () => {
    throw new Error('Conteúdo em português não deve acionar o fallback do Gemini.');
  };

  const cve = {
    id: 'CVE-2025-12346',
    title: 'Falha de segurança no Example Product',
    description: 'Uma vulnerabilidade permite que um usuário remoto acesse dados do sistema.',
  };

  try {
    const translated = await traduzirLoteCves([cve]);
    assert.deepEqual(translated, [cve]);
  } finally {
    console.warn = previousWarn;
    if (previousKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previousKey;
  }
});
