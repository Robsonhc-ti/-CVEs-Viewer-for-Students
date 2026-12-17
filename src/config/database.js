import mysql from 'mysql2/promise';

let pool = null;
let databaseAvailable = false;

const CREATE_VULNERABILITIES_TABLE = `
  CREATE TABLE IF NOT EXISTS vulnerabilidades (
    id VARCHAR(30) PRIMARY KEY,
    titulo VARCHAR(255) NOT NULL,
    resumo TEXT NOT NULL,
    data_publicacao DATETIME,
    cvss_nota DECIMAL(3,1),
    cvss_gravidade VARCHAR(20),
    cvss_vetor VARCHAR(120),
    explicacao_vetor VARCHAR(255),
    tipo_ataque VARCHAR(80),
    exploracao_ativa BOOLEAN DEFAULT FALSE,
    cpes JSON,
    cwe JSON,
    capecs JSON,
    links_confiaveis JSON,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB
`;

const CREATE_AI_STUDIES_TABLE = `
  CREATE TABLE IF NOT EXISTS estudos_ia (
    cve_id VARCHAR(30) PRIMARY KEY,
    resumo_detalhado TEXT,
    solucoes JSON,
    cwe_explicacao TEXT,
    capecs_detalhados JSON,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (cve_id) REFERENCES vulnerabilidades(id) ON DELETE CASCADE
  ) ENGINE=InnoDB
`;

export async function initDatabase() {
  const databaseUrl = process.env.DATABASE_URL?.trim();
  if (!databaseUrl) {
    console.warn('DATABASE_URL não está configurada; usando armazenamento em memória.');
    return false;
  }

  try {
    pool = mysql.createPool(databaseUrl);
    await pool.execute(CREATE_VULNERABILITIES_TABLE);
    await pool.execute(CREATE_AI_STUDIES_TABLE);
    databaseAvailable = true;
    console.info('Conexão MySQL disponível; tabelas verificadas.');
    return true;
  } catch (error) {
    await disableDatabase('Não foi possível inicializar o MySQL; usando armazenamento em memória.', error);
    return false;
  }
}

export function isDatabaseAvailable() {
  return databaseAvailable;
}

export async function getCachedVulnerabilityTexts(ids) {
  if (!databaseAvailable || !ids.length) return new Map();

  const placeholders = ids.map(() => '?').join(', ');
  const rows = await execute(
    `SELECT id, titulo, resumo FROM vulnerabilidades WHERE id IN (${placeholders})`,
    ids,
    'Falha ao consultar textos de CVEs',
  );
  if (!rows) return new Map();

  return new Map(rows.map((row) => [
    String(row.id).toUpperCase(),
    { titulo: row.titulo, resumo: row.resumo },
  ]));
}

export async function saveVulnerabilities(cves) {
  if (!databaseAvailable || !cves.length) return false;

  const columns = [
    'id',
    'titulo',
    'resumo',
    'data_publicacao',
    'cvss_nota',
    'cvss_gravidade',
    'cvss_vetor',
    'explicacao_vetor',
    'tipo_ataque',
    'exploracao_ativa',
    'cpes',
    'cwe',
    'capecs',
    'links_confiaveis',
  ];
  const valuesPerRow = `(${columns.map(() => '?').join(', ')})`;
  const values = cves.flatMap((cve) => [
    cve.id,
    cve.titulo ?? cve.title,
    cve.resumo ?? cve.description,
    toMysqlDateTime(cve.date),
    cve.cvss ?? null,
    cve.severity ?? null,
    cve.cvssVector ?? null,
    cve.attackVector ?? null,
    cve.tipoAtaque ?? cve.attackType ?? null,
    Boolean(cve.exploracaoAtiva ?? cve.exploited),
    JSON.stringify(cve.cpes ?? []),
    JSON.stringify(cve.cwe ?? null),
    JSON.stringify(cve.capecs ?? []),
    JSON.stringify(cve.linksConfiaveis ?? []),
  ]);
  const updates = columns
    .filter((column) => column !== 'id')
    .map((column) => `${column} = VALUES(${column})`)
    .join(', ');
  const sql = `
    INSERT INTO vulnerabilidades (${columns.join(', ')})
    VALUES ${cves.map(() => valuesPerRow).join(', ')}
    ON DUPLICATE KEY UPDATE ${updates}
  `;

  return Boolean(await execute(sql, values, 'Falha ao salvar vulnerabilidades'));
}

export async function getCachedStudy(cveId) {
  if (!databaseAvailable) return null;

  const rows = await execute(
    'SELECT resumo_detalhado, solucoes, cwe_explicacao, capecs_detalhados FROM estudos_ia WHERE cve_id = ? LIMIT 1',
    [cveId],
    `Falha ao consultar estudo salvo para ${cveId}`,
  );
  if (!rows?.length) return null;

  try {
    const row = rows[0];
    const solucoes = parseJsonColumn(row.solucoes, []);
    const capecs = parseJsonColumn(row.capecs_detalhados, []);
    if (
      typeof row.resumo_detalhado !== 'string' ||
      typeof row.cwe_explicacao !== 'string' ||
      !Array.isArray(solucoes) ||
      !Array.isArray(capecs)
    ) {
      throw new TypeError('Os campos do estudo armazenado não estão completos.');
    }
    return {
      resumoTraduzido: row.resumo_detalhado,
      solucoes,
      cweExplicacao: row.cwe_explicacao,
      capecs,
    };
  } catch (error) {
    console.error(`Estudo salvo inválido para ${cveId}; será regenerado:`, error);
    return null;
  }
}

export async function saveStudy(cveId, details) {
  if (!databaseAvailable) return false;

  const result = await execute(
    `INSERT INTO estudos_ia (cve_id, resumo_detalhado, solucoes, cwe_explicacao, capecs_detalhados)
     VALUES (?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       resumo_detalhado = VALUES(resumo_detalhado),
       solucoes = VALUES(solucoes),
       cwe_explicacao = VALUES(cwe_explicacao),
       capecs_detalhados = VALUES(capecs_detalhados)`,
    [
      cveId,
      details.resumoTraduzido,
      JSON.stringify(details.solucoes),
      details.cweExplicacao,
      JSON.stringify(details.capecs),
    ],
    `Falha ao salvar estudo de ${cveId}`,
  );
  return Boolean(result);
}

async function execute(sql, parameters, context) {
  if (!databaseAvailable || !pool) return null;
  try {
    const [result] = await pool.execute(sql, parameters);
    return result;
  } catch (error) {
    await disableDatabase(`${context}; alternando para armazenamento em memória.`, error);
    return null;
  }
}

async function disableDatabase(message, error) {
  console.error(message, error);
  databaseAvailable = false;
  const currentPool = pool;
  pool = null;
  if (!currentPool) return;

  try {
    await currentPool.end();
  } catch (closeError) {
    console.error('Falha ao encerrar o pool MySQL após erro:', closeError);
  }
}

function parseJsonColumn(value, fallback) {
  if (value === null || value === undefined) return fallback;
  const text = Buffer.isBuffer(value) ? value.toString('utf8') : value;
  return typeof text === 'string' ? JSON.parse(text) : text;
}

function toMysqlDateTime(value) {
  if (!value) return null;
  const text = String(value);
  if (/^\d{4}-\d{2}-\d{2}$/.test(text)) return `${text} 00:00:00`;
  return text.replace('T', ' ').replace(/\.\d{3}Z?$/, '').replace(/Z$/, '');
}
