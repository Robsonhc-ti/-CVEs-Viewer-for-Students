import { mockCves } from '../data/mockCves.js';

export function listCves(filters = {}) {
  const search = normalize(filters.search ?? '');
  const severity = filters.severity ?? 'Todos';
  const attackType = filters.attackType ?? 'Todos';

  return mockCves.filter((cve) => {
    const matchesSearch =
      !search ||
      normalize(
        [
          cve.id,
          cve.title,
          cve.description,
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

export function getCveById(id) {
  return mockCves.find((cve) => cve.id.toLowerCase() === String(id).toLowerCase()) ?? null;
}

function normalize(value) {
  return String(value)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}
