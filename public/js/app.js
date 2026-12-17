const DEFAULT_TECHNOLOGIES = ['Windows', 'Nginx', 'PostgreSQL', 'Fortinet', 'Linux', 'Docker'];
const STORAGE_KEYS = {
  technologies: 'cve-study-monitor.technologies',
  selected: 'cve-study-monitor.selected-technologies',
};

const elements = {
  chips: document.querySelector('#technology-chips'),
  inventoryCount: document.querySelector('#inventory-count'),
  addForm: document.querySelector('#add-technology-form'),
  newTechnology: document.querySelector('#new-technology'),
  clearTechnologies: document.querySelector('#clear-technologies'),
  search: document.querySelector('#search-input'),
  severity: document.querySelector('#severity-filter'),
  attack: document.querySelector('#attack-filter'),
  grid: document.querySelector('#cve-grid'),
  resultsCount: document.querySelector('#results-count'),
  backdrop: document.querySelector('#dossier-backdrop'),
  dossierModal: document.querySelector('#dossier-modal'),
  dossierTitle: document.querySelector('#dossier-title'),
  dossierContent: document.querySelector('#dossier-content'),
  closeDossier: document.querySelector('#close-dossier'),
  tutorPanel: document.querySelector('#tutor-panel'),
  closeTutor: document.querySelector('#close-tutor'),
  chatForm: document.querySelector('#chat-form'),
  chatInput: document.querySelector('#chat-input'),
  chatMessages: document.querySelector('#chat-messages'),
  toast: document.querySelector('#toast'),
};

let cves = [];
let technologies = readStorage(STORAGE_KEYS.technologies, DEFAULT_TECHNOLOGIES);
let selectedTechnologies = readStorage(STORAGE_KEYS.selected, DEFAULT_TECHNOLOGIES);
let activeCve = null;
let chatHistory = [];
let lastFocusedElement = null;
let toastTimer;

initialize();

function initialize() {
  renderTechnologyChips();
  bindEvents();
  loadCves();
}

function bindEvents() {
  elements.addForm.addEventListener('submit', addTechnology);
  elements.clearTechnologies.addEventListener('click', clearSelectedTechnologies);
  elements.search.addEventListener('input', renderCves);
  elements.severity.addEventListener('change', renderCves);
  elements.attack.addEventListener('change', renderCves);
  elements.closeDossier.addEventListener('click', closeDossier);
  elements.closeTutor.addEventListener('click', closeTutor);
  elements.backdrop.addEventListener('click', (event) => {
    if (event.target === elements.backdrop) closeDossier();
  });
  elements.chatForm.addEventListener('submit', sendChatMessage);
  document.addEventListener('keydown', handleKeydown);
}

async function loadCves() {
  try {
    const response = await fetch('/api/cves');
    if (!response.ok) throw new Error('Não foi possível carregar as vulnerabilidades.');
    const result = await response.json();
    cves = result.data;
    renderCves();
  } catch (error) {
    elements.grid.setAttribute('aria-busy', 'false');
    elements.grid.innerHTML = `<div class="empty-state"><strong>Não foi possível carregar o feed</strong><p>${escapeHtml(error.message)}</p><button class="button button-secondary" type="button" data-action="retry">Tentar novamente</button></div>`;
    elements.grid.querySelector('[data-action="retry"]').addEventListener('click', loadCves);
    elements.resultsCount.textContent = 'Erro ao carregar';
  }
}

function renderTechnologyChips() {
  const normalized = uniqueNames(technologies);
  technologies = normalized;
  selectedTechnologies = selectedTechnologies.filter((name) =>
    technologies.some((technology) => technology.toLocaleLowerCase('pt-BR') === name.toLocaleLowerCase('pt-BR')),
  );
  saveInventory();
  elements.chips.replaceChildren();

  for (const technology of technologies) {
    const chip = document.createElement('button');
    const selected = isSelected(technology);
    chip.className = `technology-chip${selected ? ' is-selected' : ''}`;
    chip.type = 'button';
    chip.setAttribute('aria-pressed', String(selected));
    chip.textContent = technology;
    chip.addEventListener('click', () => toggleTechnology(technology));
    elements.chips.append(chip);
  }

  elements.inventoryCount.textContent = `${selectedTechnologies.length} selecionada${selectedTechnologies.length === 1 ? '' : 's'}`;
}

function addTechnology(event) {
  event.preventDefault();
  const name = elements.newTechnology.value.trim();
  if (!name) return;

  if (technologies.some((technology) => technology.toLocaleLowerCase('pt-BR') === name.toLocaleLowerCase('pt-BR'))) {
    showToast('Essa tecnologia já está no inventário.');
    return;
  }

  technologies.push(name);
  selectedTechnologies.push(name);
  elements.newTechnology.value = '';
  renderTechnologyChips();
  renderCves();
}

function toggleTechnology(name) {
  if (isSelected(name)) {
    selectedTechnologies = selectedTechnologies.filter(
      (technology) => technology.toLocaleLowerCase('pt-BR') !== name.toLocaleLowerCase('pt-BR'),
    );
  } else {
    selectedTechnologies.push(name);
  }
  saveInventory();
  renderTechnologyChips();
  renderCves();
}

function clearSelectedTechnologies() {
  selectedTechnologies = [];
  saveInventory();
  renderTechnologyChips();
  renderCves();
}

function renderCves() {
  const search = normalize(elements.search.value);
  const severity = elements.severity.value;
  const attackType = elements.attack.value;
  const filtered = cves
    .filter((cve) => {
      const searchable = normalize([
        cve.id,
        cve.title,
        cve.description,
        cve.attackType,
        ...cve.cpes.map(({ technology, product }) => `${technology} ${product}`),
      ].join(' '));
      return (
        (!search || searchable.includes(search)) &&
        (severity === 'Todos' || cve.severity === severity) &&
        (attackType === 'Todos' || cve.attackType === attackType)
      );
    })
    .sort((first, second) => {
      const firstMatch = getMatches(first).length > 0;
      const secondMatch = getMatches(second).length > 0;
      return Number(secondMatch) - Number(firstMatch) || new Date(second.date) - new Date(first.date);
    });

  elements.grid.setAttribute('aria-busy', 'false');
  elements.resultsCount.textContent = `${filtered.length} ${filtered.length === 1 ? 'resultado' : 'resultados'}`;
  if (!filtered.length) {
    elements.grid.innerHTML = '<div class="empty-state"><strong>Nenhuma vulnerabilidade encontrada</strong><p>Altere os filtros ou tente outra busca.</p></div>';
    return;
  }

  elements.grid.innerHTML = filtered.map(renderCard).join('');
  elements.grid.querySelectorAll('[data-cve-id]').forEach((card) => {
    card.addEventListener('click', () => openDossier(card.dataset.cveId));
  });
}

function renderCard(cve) {
  const matches = getMatches(cve);
  const severityClass = severityToClass(cve.severity);
  const technologyTag = matches.length
    ? `<span class="match-tag"><span aria-hidden="true">✓</span> Afeta: ${escapeHtml(matches[0])}</span>`
    : '';
  return `
    <button class="cve-card" type="button" data-cve-id="${escapeHtml(cve.id)}" aria-label="Abrir dossiê de ${escapeHtml(cve.id)}">
      <span class="card-topline"><span class="severity-badge ${severityClass}">${escapeHtml(cve.severity)}</span>${cve.exploited ? '<span class="exploited-badge"><span aria-hidden="true">✦</span> Exploração ativa</span>' : ''}<time datetime="${escapeHtml(cve.date)}">${formatDate(cve.date)}</time></span>
      <span class="card-id">${escapeHtml(cve.id)}</span>
      <span class="card-title">${escapeHtml(cve.title)}</span>
      <span class="card-description">${escapeHtml(cve.description)}</span>
      <span class="card-footer"><span class="attack-tag">${escapeHtml(cve.attackType)}</span>${technologyTag}</span>
    </button>`;
}

function openDossier(id) {
  activeCve = cves.find((cve) => cve.id === id);
  if (!activeCve) return;
  lastFocusedElement = document.activeElement;
  chatHistory = [];
  elements.dossierTitle.textContent = activeCve.id;
  elements.dossierContent.innerHTML = renderDossier(activeCve);
  elements.chatMessages.innerHTML = '<div class="chat-welcome"><strong>Vamos estudar esta falha?</strong><span>Posso explicar a causa, o impacto ou os passos de correção.</span></div>';
  elements.tutorPanel.classList.remove('is-open');
  elements.tutorPanel.setAttribute('aria-hidden', 'true');
  bindDossierTutorButton();
  elements.backdrop.hidden = false;
  document.body.classList.add('modal-open');
  elements.closeDossier.focus();
  elements.dossierContent.setAttribute('aria-busy', 'true');
  loadDossierDetails(id);
}

async function loadDossierDetails(id) {
  try {
    const response = await fetch(`/api/cves/${encodeURIComponent(id)}/detalhes`);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Não foi possível carregar os detalhes.');
    if (activeCve?.id !== id) return;

    const details = result.data;
    const detailedCve = {
      ...activeCve,
      description: details.resumoTraduzido || activeCve.description,
      solucoes: details.solucoes?.length ? details.solucoes : activeCve.solucoes,
      cwe: {
        ...activeCve.cwe,
        title: details.cweTitle || activeCve.cwe.title,
        description: details.cweExplicacao || activeCve.cwe.description,
      },
      capecs: details.capecs ?? activeCve.capecs,
    };
    elements.dossierContent.innerHTML = renderDossier(detailedCve);
    bindDossierTutorButton();
  } catch (error) {
    if (activeCve?.id === id) showToast(error.message);
  } finally {
    if (activeCve?.id === id) elements.dossierContent.setAttribute('aria-busy', 'false');
  }
}

function bindDossierTutorButton() {
  elements.dossierContent.querySelector('#open-tutor').addEventListener('click', openTutor);
}

function renderDossier(cve) {
  const orderedCpes = [...cve.cpes].sort((first, second) => {
    const firstMatch = isSelected(first.technology);
    const secondMatch = isSelected(second.technology);
    return Number(secondMatch) - Number(firstMatch);
  });
  const cpeItems = orderedCpes.map((cpe) => `
    <li class="product-item">
      <div><strong>${escapeHtml(cpe.technology)} · ${escapeHtml(cpe.product)}</strong><span class="technical-id">${escapeHtml(cpe.version)}</span></div>
      ${isSelected(cpe.technology) ? `<span class="match-tag"><span aria-hidden="true">✓</span> No inventário</span>` : ''}
    </li>`).join('');
  const solutions = cve.solucoes.map((solution, index) => `
    <li class="solution-item"><span class="step-number">${index + 1}</span><div><span class="solution-type">${escapeHtml(solution.type)}</span><strong>${escapeHtml(solution.title)}</strong><p>${escapeHtml(solution.description)}</p></div></li>`).join('');
  const capecs = cve.capecs.map((capec) => `
    <article class="study-card"><span class="technical-id">${escapeHtml(capec.id)}</span><h4>${escapeHtml(capec.title)}</h4><p>${escapeHtml(capec.description)}</p></article>`).join('');
  const links = cve.linksConfiaveis.map((link) => `
    <li><a href="${escapeHtml(link.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.label)} <span aria-hidden="true">↗</span></a></li>`).join('');

  return `
    <section class="dossier-section"><p class="eyebrow">01 · PRODUTOS AFETADOS</p><h3>Produtos Afetados (CPE)</h3><ul class="product-list">${cpeItems}</ul></section>
    <section class="dossier-section"><p class="eyebrow">02 · CONTEXTO</p><h3>Resumo do CVE</h3><p class="dossier-description">${escapeHtml(cve.description)}</p><div class="summary-metrics"><div><span>Gravidade</span><strong class="severity-text ${severityToClass(cve.severity)}">${escapeHtml(cve.severity)}</strong></div><div><span>Nota CVSS</span><strong>${escapeHtml(String(cve.cvss))}<small> / 10</small></strong></div><div><span>Vetor de ataque</span><strong>${escapeHtml(cve.attackVector)}</strong></div><div><span>Categoria</span><strong>${escapeHtml(cve.attackType)}</strong></div></div></section>
    <section class="dossier-section"><p class="eyebrow">03 · AÇÃO RECOMENDADA</p><h3>Como Resolver</h3><ol class="solution-list">${solutions}</ol></section>
    <section class="dossier-section"><p class="eyebrow">04 · APRENDIZADO</p><h3>Estudo da Falha (CWE + CAPEC)</h3><article class="cwe-card"><span class="technical-id">${escapeHtml(cve.cwe.id)}</span><h4>${escapeHtml(cve.cwe.title)}</h4><p>${escapeHtml(cve.cwe.description)}</p></article><div class="study-grid">${capecs}</div></section>
    <section class="dossier-section"><p class="eyebrow">05 · FONTES</p><h3>Links Confiáveis</h3><ul class="reference-list">${links}</ul></section>
    <div class="dossier-actions"><button class="button button-primary" id="open-tutor" type="button"><span aria-hidden="true">✦</span> Tirar dúvidas com Tutor IA</button></div>`;
}

function openTutor() {
  elements.tutorPanel.classList.add('is-open');
  elements.tutorPanel.setAttribute('aria-hidden', 'false');
  elements.chatInput.focus();
}

function closeTutor() {
  elements.tutorPanel.classList.remove('is-open');
  elements.tutorPanel.setAttribute('aria-hidden', 'true');
  elements.dossierContent.querySelector('#open-tutor')?.focus();
}

function closeDossier() {
  elements.backdrop.hidden = true;
  document.body.classList.remove('modal-open');
  activeCve = null;
  chatHistory = [];
  lastFocusedElement?.focus();
}

async function sendChatMessage(event) {
  event.preventDefault();
  const message = elements.chatInput.value.trim();
  if (!message || !activeCve) return;

  appendChatMessage('user', message);
  chatHistory.push({ role: 'user', content: message });
  elements.chatInput.value = '';
  const submitButton = elements.chatForm.querySelector('button');
  submitButton.disabled = true;
  const pending = appendChatMessage('assistant', 'Preparando uma explicação…', true);

  try {
    const response = await fetch('/api/tutor/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cveId: activeCve.id, message, history: chatHistory.slice(-12) }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Não foi possível obter uma resposta.');
    pending.textContent = result.message;
    chatHistory.push({ role: 'assistant', content: result.message });
  } catch (error) {
    pending.textContent = error.message;
    pending.classList.add('message-error');
  } finally {
    submitButton.disabled = false;
    elements.chatMessages.scrollTop = elements.chatMessages.scrollHeight;
    elements.chatInput.focus();
  }
}

function appendChatMessage(role, text, pending = false) {
  const message = document.createElement('div');
  message.className = `chat-message ${role === 'user' ? 'user-message' : 'assistant-message'}${pending ? ' is-pending' : ''}`;
  message.textContent = text;
  elements.chatMessages.append(message);
  elements.chatMessages.scrollTop = elements.chatMessages.scrollHeight;
  return message;
}

function handleKeydown(event) {
  if (event.key === 'Escape') {
    if (elements.tutorPanel.classList.contains('is-open')) closeTutor();
    else if (!elements.backdrop.hidden) closeDossier();
  }

  if (event.key === 'Tab' && !elements.backdrop.hidden && !elements.tutorPanel.classList.contains('is-open')) {
    const focusable = [...elements.dossierModal.querySelectorAll('button:not(:disabled), a[href], input, textarea, select, [tabindex]:not([tabindex="-1"])')];
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
}

function getMatches(cve) {
  return [...new Set(cve.cpes
    .filter(({ technology }) => isSelected(technology))
    .map(({ technology }) => technology))];
}

function isSelected(name) {
  return selectedTechnologies.some((technology) => technology.toLocaleLowerCase('pt-BR') === name.toLocaleLowerCase('pt-BR'));
}

function saveInventory() {
  localStorage.setItem(STORAGE_KEYS.technologies, JSON.stringify(technologies));
  localStorage.setItem(STORAGE_KEYS.selected, JSON.stringify(selectedTechnologies));
}

function readStorage(key, fallback) {
  try {
    const value = JSON.parse(localStorage.getItem(key));
    return Array.isArray(value) && value.every((item) => typeof item === 'string') ? value : [...fallback];
  } catch {
    return [...fallback];
  }
}

function uniqueNames(names) {
  const seen = new Set();
  return names.map((name) => name.trim()).filter((name) => {
    const normalized = name.toLocaleLowerCase('pt-BR');
    if (!normalized || seen.has(normalized)) return false;
    seen.add(normalized);
    return true;
  });
}

function normalize(value) {
  return String(value).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLocaleLowerCase('pt-BR').trim();
}

function severityToClass(severity) {
  return `severity-${normalize(severity)}`;
}

function formatDate(value) {
  return new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' }).format(new Date(`${value}T00:00:00Z`));
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

function showToast(message) {
  elements.toast.textContent = message;
  elements.toast.classList.add('is-visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => elements.toast.classList.remove('is-visible'), 2800);
}
