/**
 * ThreatByte dashboard: loads an edition, then renders the summary, tabs and stories.
 */

// Which payload array each tab shows
const SECTIONS = {
  all: { field: 'articles', label: 'Daily briefing', intro: '' },
  ai: {
    field: 'ai_articles',
    label: 'AI security',
    intro: 'Attacks on AI systems, AI-assisted intrusions, deepfakes and model risks from the past 7 days.'
  },
  india: {
    field: 'india_articles',
    label: 'India',
    intro: 'Cyberattacks, data breaches and online fraud affecting India from the past 7 days.'
  }
};

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const TREND_EDITIONS = 30;
const STALE_AFTER_HOURS = 36;

// Placeholders that earlier editions stored in place of real values
const PLACEHOLDER = /^(general (industry|enterprise)|none|n\/?a|unknown.*|unattributed|vendor name)$/i;
const BOILERPLATE = /Further technical telemetry is developing/;

const $ = id => document.getElementById(id);

const state = {
  section: 'all',
  edition: 'latest',
  payload: null,
  archive: [],
  visible: [],
  request: 0
};

document.addEventListener('DOMContentLoaded', async () => {
  setupEventListeners();
  state.section = sectionFromHash();
  const date = new URLSearchParams(location.search).get('date');
  await loadArchive();
  await loadEdition(/^\d{4}-\d{2}-\d{2}$/.test(date || '') ? date : 'latest');
  if (state.section !== 'all') $('section-tabs').scrollIntoView();
});

/* ---------- Loading ---------- */

async function fetchJson(path) {
  const res = await fetch(`../data/${path}?v=${Date.now()}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function loadArchive() {
  try {
    state.archive = await fetchJson('archive.json');
  } catch (err) {
    console.warn('Archive index not available:', err);
    return;
  }
  // The newest edition is already the "Latest edition" option
  state.archive.slice(1).forEach(item => {
    $('briefing-date-select').add(new Option(formatDate(item.date), item.date));
  });
}

async function loadEdition(edition) {
  // The newest dated edition and "latest" are the same thing
  if (state.archive.length && edition === state.archive[0].date) edition = 'latest';
  const request = ++state.request;

  let payload;
  try {
    payload = await fetchJson(edition === 'latest' ? 'latest.json' : `daily/${edition}.json`);
  } catch (err) {
    console.warn(`Could not load edition ${edition}:`, err);
    if (request !== state.request) return;
    if (state.payload) {
      $('briefing-date-select').value = state.edition;
      showToast('That edition could not be loaded.');
    } else {
      $('edition-line').textContent = '';
      $('lead-title').textContent = 'The briefing could not be loaded';
      $('feed').innerHTML = emptyState('The briefing could not be loaded', 'Check your connection, then try again.', 'Try again', 'retry');
    }
    return;
  }
  if (request !== state.request) return; // a newer choice was made meanwhile

  Object.values(SECTIONS).forEach(({ field }) => {
    if (Array.isArray(payload[field])) payload[field] = payload[field].map(normalizeArticle);
    else delete payload[field];
  });

  state.payload = payload;
  state.edition = edition;
  $('briefing-date-select').value = edition;
  updateUrl();
  renderSummary();
  renderTrend();
  showSection(state.section);
}

/**
 * Feed and model text is untrusted: keep only known severities, well-formed CVE IDs
 * and web links, and drop placeholder text saved by earlier editions.
 */
function normalizeArticle(art) {
  const severity = String(art.severity || '').toUpperCase();
  const title = String(art.title || 'Untitled');
  const basic = art.analysis === 'basic' || BOILERPLATE.test(art.technical_breakdown || '');
  const texts = list => (Array.isArray(list) ? list : []).filter(v => typeof v === 'string' && v && !PLACEHOLDER.test(v));

  let summary = String(art.executive_summary || '');
  if (summary.startsWith(`${title}. `)) summary = summary.slice(title.length + 2);

  return {
    title,
    summary: summary === title ? '' : summary,
    source: String(art.source || 'Unknown source'),
    url: /^https?:\/\//i.test(art.url || '') ? art.url : '',
    publishedAt: art.published_at,
    severity: SEVERITIES.includes(severity) ? severity : 'MEDIUM',
    score: basic ? null : Number(art.severity_score) || null,
    category: /\|/.test(art.threat_category || '') ? 'Uncategorised' : String(art.threat_category || 'Uncategorised'),
    cves: (art.cve_ids || []).filter(c => /^CVE-\d{4}-\d{4,}$/i.test(c)).map(c => c.toUpperCase()),
    vendors: texts(art.affected_vendors),
    actor: PLACEHOLDER.test(art.threat_actor || '') ? '' : String(art.threat_actor || ''),
    breakdown: basic ? '' : String(art.technical_breakdown || ''),
    mitigations: basic ? [] : texts(art.actionable_mitigations),
    headlineOnly: !!art.headline_only,
    basic
  };
}

/* ---------- Summary ---------- */

function renderSummary() {
  const { payload, edition } = state;
  const stories = payload.articles || [];
  const count = severity => stories.filter(a => a.severity === severity).length;

  const generated = parseGenerated(payload.generated_at);
  $('edition-line').textContent = formatDate(payload.date, { weekday: 'long' }) +
    (generated ? ` · Updated ${edition === 'latest' ? timeAgo(generated) : formatDateTime(generated)}` : '');

  const level = ((payload.metrics || {}).overall_threat_level || '').split(' (')[0].toLowerCase();
  $('stat-level').textContent = level ? level[0].toUpperCase() + level.slice(1) : '–';
  $('stat-total').textContent = stories.length;
  $('stat-critical').textContent = count('CRITICAL');
  $('stat-high').textContent = count('HIGH');
  $('stat-cves').textContent = new Set(stories.flatMap(a => a.cves)).size;

  const notices = [];
  const ageHours = generated ? (Date.now() - generated) / 36e5 : 0;
  if (edition === 'latest' && ageHours > STALE_AFTER_HOURS) {
    notices.push('Today\'s edition has not been published yet, so this is the most recent one.');
  }
  if (stories.length && stories.every(a => a.basic)) {
    notices.push('AI analysis was not available for this edition. Topics and severity are estimated from keywords.');
  }
  $('edition-notice').textContent = notices.join(' ');
  $('edition-notice').classList.toggle('hidden', !notices.length);

  const lead = stories[0];
  $('lead-title').textContent = lead ? lead.title : 'No stories in this edition';
  $('lead-summary').textContent = lead ? lead.summary : '';
  $('lead-meta').innerHTML = lead
    ? `${severityTag(lead)}<span>${escapeHtml(lead.source)}</span>${sourceLink(lead)}`
    : '';

  Object.entries(SECTIONS).forEach(([name, { field }]) => {
    $(`count-${name}`).textContent = payload[field] ? payload[field].length : '';
  });
}

function renderTrend() {
  const editions = state.archive.slice(0, TREND_EDITIONS).reverse();
  if (!editions.length) {
    $('trend-readout').textContent = 'No past editions are available.';
    return;
  }
  const max = Math.max(1, ...editions.map(e => e.critical_threats || 0));
  $('trend').innerHTML = editions.map(e => {
    const n = e.critical_threats || 0;
    const current = e.date === state.payload.date;
    return `<button type="button" class="trend-bar${n ? '' : ' zero'}${current ? ' current' : ''}" data-date="${escapeHtml(e.date)}"
      ${current ? 'aria-current="true"' : ''} aria-label="${escapeHtml(trendLabel(e))}"><span style="height:${n / max * 100}%"></span></button>`;
  }).join('');
  $('trend-axis').innerHTML = `<span>${formatDate(editions[0].date, { year: undefined })}</span>` +
    `<span>Highest: ${max}</span><span>${formatDate(editions[editions.length - 1].date, { year: undefined })}</span>`;
  resetTrendReadout();
}

const trendLabel = e => `${formatDate(e.date)}: ${e.critical_threats || 0} critical of ${e.total_incidents} stories`;

function resetTrendReadout() {
  const current = state.archive.find(e => state.payload && e.date === state.payload.date);
  $('trend-readout').textContent = current ? trendLabel(current) : 'Select a bar to open that edition.';
}

/* ---------- Sections and filters ---------- */

function sectionFromHash() {
  const name = location.hash.slice(1);
  return Object.hasOwn(SECTIONS, name) ? name : 'all';
}

function updateUrl() {
  const query = state.edition === 'latest' ? '' : `?date=${state.edition}`;
  const hash = state.section === 'all' ? '' : `#${state.section}`;
  history.replaceState(null, '', location.pathname + query + hash);
}

function showSection(name) {
  state.section = name;
  $('section-tabs').querySelectorAll('.tab').forEach(tab => {
    const active = tab.dataset.section === name;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-pressed', active);
  });
  $('section-intro').textContent = SECTIONS[name].intro;
  renderFeed();
}

function clearFilters() {
  $('search-input').value = '';
  $('category-filter').value = 'ALL';
  $('severity-filter').value = 'ALL';
}

function selectSection(name) {
  clearFilters(); // a filter left over from another tab can make this one look empty
  showSection(name);
  updateUrl();
}

function renderFeed() {
  if (!state.payload) return;
  const { field, label } = SECTIONS[state.section];
  const stories = state.payload[field];
  $('results-count').textContent = '';
  state.visible = [];

  if (!stories) {
    $('feed').innerHTML = emptyState(
      `The ${label} section is not in this edition`,
      state.edition === 'latest'
        ? 'It will appear when the next daily edition is published.'
        : 'This edition was published before the section was added.',
      'Show the daily briefing', 'daily');
    return;
  }
  if (!stories.length) {
    $('feed').innerHTML = emptyState('No stories found', `Nothing matched the ${label} section for this edition.`);
    return;
  }

  const query = $('search-input').value.trim().toLowerCase();
  const category = $('category-filter').value;
  const severity = $('severity-filter').value;

  state.visible = stories.filter(a =>
    (category === 'ALL' || a.category === category) &&
    // Severity is not shown for headline-only stories, so it does not match them either
    (severity === 'ALL' || (!a.headlineOnly && a.severity === severity)) &&
    (!query || [a.title, a.summary, a.source, a.actor, ...a.cves, ...a.vendors].some(t => t.toLowerCase().includes(query)))
  );

  $('results-count').textContent = state.visible.length === stories.length
    ? `${stories.length} ${stories.length === 1 ? 'story' : 'stories'}`
    : `${state.visible.length} of ${stories.length} stories`;

  $('feed').innerHTML = state.visible.length
    ? state.visible.map(storyCard).join('')
    : emptyState('No stories match your filters', 'Try another keyword, topic or severity.', 'Clear filters', 'clear');
}

/* ---------- Templates ---------- */

function severityTag(a) {
  if (a.headlineOnly) return '';
  const name = a.severity[0] + a.severity.slice(1).toLowerCase();
  return `<span class="severity"><i class="dot ${a.severity}"></i>${name}</span>`;
}

function sourceLink(a) {
  if (!a.url) return '';
  return `<a href="${escapeHtml(a.url)}" target="_blank" rel="noopener noreferrer">Read source<svg class="icon" aria-hidden="true"><use href="#i-external"/></svg></a>`;
}

const storyTags = a => `${severityTag(a)}<span>${a.headlineOnly ? 'Headline only' : escapeHtml(a.category)}</span>`;

const hasDetails = a => !!(a.breakdown || a.mitigations.length);

function storyCard(a, i) {
  const title = escapeHtml(a.title);
  const heading = hasDetails(a) ? `<button type="button" data-action="details" data-index="${i}">${title}</button>`
    : a.url ? `<a href="${escapeHtml(a.url)}" target="_blank" rel="noopener noreferrer">${title}</a>`
    : title;
  const chips = a.cves.map(c => `<button type="button" class="chip" data-action="cve" data-cve="${c}" title="Show stories naming ${c}">${c}</button>`)
    .concat(a.vendors.map(v => `<span class="chip">${escapeHtml(v)}</span>`)).join('');

  return `
    <article class="story">
      <div class="story-tags">${storyTags(a)}</div>
      <h3>${heading}</h3>
      ${a.summary ? `<p class="story-summary">${escapeHtml(a.summary)}</p>` : ''}
      ${chips ? `<div class="chips">${chips}</div>` : ''}
      <div class="story-foot">
        <span class="source">${escapeHtml(a.source)} · ${timeAgo(a.publishedAt)}</span>
        ${hasDetails(a) ? `<button type="button" class="link-btn" data-action="details" data-index="${i}">Details</button>` : ''}
        <button type="button" class="link-btn" data-action="copy" data-index="${i}">Copy</button>
        ${sourceLink(a)}
      </div>
    </article>`;
}

function emptyState(title, text, button, action) {
  return `<div class="empty"><h3>${escapeHtml(title)}</h3><p>${escapeHtml(text)}</p>
    ${button ? `<button type="button" class="btn" data-action="${action}">${escapeHtml(button)}</button>` : ''}</div>`;
}

function openDetails(a) {
  const facts = [
    ['Severity score', a.score && `${a.score} out of 10 (AI estimate)`],
    ['CVEs', a.cves.join(', ')],
    ['Affected', a.vendors.join(', ')],
    ['Threat actor', a.actor],
    ['Source', `${a.source}, ${timeAgo(a.publishedAt)}`]
  ].filter(([, value]) => value);

  $('dialog-tags').innerHTML = storyTags(a);
  $('dialog-body').innerHTML = `
    <h2 id="dialog-title">${escapeHtml(a.title)}</h2>
    <dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${escapeHtml(v)}</dd>`).join('')}</dl>
    ${a.summary ? `<h3>Summary</h3><p>${escapeHtml(a.summary)}</p>` : ''}
    ${a.breakdown ? `<h3>How it works</h3><p>${escapeHtml(a.breakdown)}</p>` : ''}
    ${a.mitigations.length ? `<h3>What to do</h3><ul>${a.mitigations.map(m => `<li>${escapeHtml(m)}</li>`).join('')}</ul>` : ''}`;
  $('dialog-source').classList.toggle('hidden', !a.url);
  $('dialog-source').href = a.url;
  $('dialog-copy').onclick = () => copyText(storyText(a), 'Summary copied');
  $('story-dialog').showModal();
  $('dialog-body').scrollTop = 0;
}

/* ---------- Events ---------- */

function setupEventListeners() {
  $('briefing-date-select').addEventListener('change', e => loadEdition(e.target.value));
  $('search-input').addEventListener('input', renderFeed);
  $('category-filter').addEventListener('change', renderFeed);
  $('severity-filter').addEventListener('change', renderFeed);
  $('btn-copy-briefing').addEventListener('click', copyBriefing);

  $('section-tabs').addEventListener('click', e => {
    const tab = e.target.closest('.tab');
    if (tab) selectSection(tab.dataset.section);
  });
  window.addEventListener('hashchange', () => {
    selectSection(sectionFromHash());
    $('section-tabs').scrollIntoView();
  });

  const trend = $('trend');
  trend.addEventListener('click', e => {
    const bar = e.target.closest('.trend-bar');
    if (bar) loadEdition(bar.dataset.date);
  });
  const preview = e => {
    const bar = e.target.closest('.trend-bar');
    if (bar) $('trend-readout').textContent = bar.getAttribute('aria-label');
  };
  trend.addEventListener('mouseover', preview);
  trend.addEventListener('focusin', preview);
  trend.addEventListener('mouseleave', resetTrendReadout);
  trend.addEventListener('focusout', resetTrendReadout);

  $('feed').addEventListener('click', e => {
    const target = e.target.closest('[data-action]');
    if (!target) return;
    const story = state.visible[target.dataset.index];
    switch (target.dataset.action) {
      case 'details': openDetails(story); break;
      case 'copy': copyText(storyText(story), 'Summary copied'); break;
      case 'cve': $('search-input').value = target.dataset.cve; renderFeed(); break;
      case 'clear': clearFilters(); renderFeed(); break;
      case 'daily': selectSection('all'); break;
      case 'retry': location.reload(); break;
    }
  });

  const dialog = $('story-dialog');
  $('dialog-close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', e => { if (e.target === dialog) dialog.close(); });
}

/* ---------- Copying ---------- */

function storyText(a) {
  return [
    a.headlineOnly ? a.title : `[${a.severity}] ${a.title}`,
    a.cves.length ? `CVEs: ${a.cves.join(', ')}` : '',
    a.summary,
    a.mitigations.length ? `What to do:\n${a.mitigations.map(m => `- ${m}`).join('\n')}` : '',
    a.url ? `Source: ${a.url}` : ''
  ].filter(Boolean).join('\n\n');
}

function copyBriefing() {
  const { field, label } = SECTIONS[state.section];
  const stories = (state.payload && state.payload[field]) || [];
  if (!stories.length) {
    showToast('There are no stories to copy in this section.');
    return;
  }
  const items = stories.slice(0, 5).map((a, i) =>
    [`${i + 1}. ${a.headlineOnly ? '' : `[${a.severity}] `}${a.title}`, a.summary, a.url].filter(Boolean).join('\n'));
  // Always link to this dated edition, because "latest" will have moved on by tomorrow
  const link = `${location.origin}${location.pathname}?date=${state.payload.date}${state.section === 'all' ? '' : `#${state.section}`}`;
  copyText([`ThreatByte: ${label}, ${formatDate(state.payload.date)}`, ...items, `Full briefing: ${link}`].join('\n\n'), 'Briefing copied');
}

async function copyText(text, message) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(message);
  } catch (err) {
    showToast('Your browser blocked copying.');
  }
}

let toastTimer;
function showToast(message) {
  // An open dialog covers everything outside it, so show the toast inside
  const dialog = $('story-dialog');
  (dialog.open ? dialog : document.body).append($('toast'));
  $('toast').textContent = message;
  $('toast').classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').classList.add('hidden'), 2500);
}

/* ---------- Formatting ---------- */

function formatDate(date, options = {}) {
  const d = new Date(`${date}T00:00:00Z`);
  if (isNaN(d)) return String(date || '');
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC', ...options });
}

// "2026-12-28 10:25:59 UTC" is not a format every browser can parse
function parseGenerated(text) {
  const d = new Date(String(text || '').replace(' UTC', 'Z').replace(' ', 'T'));
  return isNaN(d) ? null : d;
}

const formatDateTime = d => d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

function timeAgo(value) {
  const d = new Date(value);
  if (!value || isNaN(d)) return 'date unknown';
  const minutes = Math.max(0, Math.round((Date.now() - d) / 6e4));
  if (minutes < 60) return minutes < 2 ? 'just now' : `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  if (hours < 24 * 8) return `${Math.round(hours / 24)} days ago`;
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
