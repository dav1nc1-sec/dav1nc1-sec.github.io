// Homepage: search, filter chips and sorting for the Codex cards.
(function () {
  const grid = document.getElementById('codex-cards');
  if (!grid) return;

  const items = [...grid.querySelectorAll('.codex-item')];
  const search = document.getElementById('codex-search');
  const sort = document.getElementById('codex-sort');
  const chipRow = document.getElementById('codex-chips');
  const count = document.getElementById('codex-count');
  const empty = document.getElementById('codex-empty');

  const DIFF_ORDER = ['easy', 'medium', 'hard', 'insane'];
  const data = items.map((el, i) => ({
    el,
    i,
    title: el.dataset.title || '',
    date: el.dataset.date || '',
    difficulty: el.dataset.difficulty || '',
    tags: (el.dataset.tags || '').split('|').filter(Boolean),
    text: (el.dataset.text || '') + ' ' + (el.dataset.tags || '').replace(/\|/g, ' '),
  }));

  // ---- Filter chips: "All", each difficulty present, then each tag. ----
  const state = { q: '', filter: 'all', sort: 'newest' };
  const difficulties = DIFF_ORDER.filter((d) => data.some((w) => w.difficulty === d));
  const tagCounts = new Map();
  data.forEach((w) => w.tags.forEach((t) => tagCounts.set(t, (tagCounts.get(t) || 0) + 1)));
  const tags = [...tagCounts.keys()].sort((a, b) => tagCounts.get(b) - tagCounts.get(a) || a.localeCompare(b));

  function chip(label, value) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ol-cut ol-chip is-small';
    b.textContent = label;
    b.dataset.value = value;
    b.setAttribute('aria-pressed', value === state.filter ? 'true' : 'false');
    b.addEventListener('click', () => {
      state.filter = state.filter === value && value !== 'all' ? 'all' : value;
      update();
    });
    chipRow.appendChild(b);
  }
  if (difficulties.length + tags.length > 0) {
    chip('All', 'all');
    difficulties.forEach((d) => chip(d[0].toUpperCase() + d.slice(1), 'diff:' + d));
    tags.forEach((t) => chip('#' + t, 'tag:' + t));
  } else {
    chipRow.hidden = true;
  }

  // ---- Matching and sorting. ----
  function matches(w) {
    if (state.filter.startsWith('diff:') && w.difficulty !== state.filter.slice(5)) return false;
    if (state.filter.startsWith('tag:') && !w.tags.includes(state.filter.slice(4))) return false;
    if (!state.q) return true;
    return state.q.split(/\s+/).every((term) => w.text.includes(term));
  }

  const sorters = {
    newest: (a, b) => (b.date || '').localeCompare(a.date || '') || a.i - b.i,
    oldest: (a, b) => (a.date || '9999').localeCompare(b.date || '9999') || a.i - b.i,
    az: (a, b) => a.title.localeCompare(b.title),
    difficulty: (a, b) => rank(a) - rank(b) || a.title.localeCompare(b.title),
  };
  function rank(w) {
    const r = DIFF_ORDER.indexOf(w.difficulty);
    return r === -1 ? 99 : r;
  }

  function update() {
    const sorted = [...data].sort(sorters[state.sort]);
    let shown = 0;
    sorted.forEach((w) => {
      const ok = matches(w);
      w.el.hidden = !ok;
      if (ok) shown++;
      grid.appendChild(w.el);
    });
    chipRow.querySelectorAll('button').forEach((b) => {
      const on = b.dataset.value === state.filter;
      b.classList.toggle('is-selected', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    count.textContent = shown === data.length
      ? `${data.length} writeup${data.length === 1 ? '' : 's'}`
      : `Showing ${shown} of ${data.length}`;
    empty.hidden = shown !== 0;

    // Keep the view shareable: ?q=jwt&tag=web&sort=az
    const params = new URLSearchParams();
    if (state.q) params.set('q', state.q);
    if (state.filter !== 'all') params.set(state.filter.split(':')[0], state.filter.split(':')[1]);
    if (state.sort !== 'newest') params.set('sort', state.sort);
    const qs = params.toString();
    history.replaceState(null, '', location.pathname + (qs ? '?' + qs : '') + location.hash);
  }

  // ---- Wiring. ----
  search.addEventListener('input', () => { state.q = search.value.trim().toLowerCase(); update(); });
  sort.addEventListener('change', () => { state.sort = sort.value; update(); });
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement !== search && !/input|textarea|select/i.test(document.activeElement.tagName)) {
      e.preventDefault();
      search.focus();
    } else if (e.key === 'Escape' && document.activeElement === search) {
      search.value = '';
      state.q = '';
      update();
    }
  });

  // Restore a shared view from the URL.
  const p = new URLSearchParams(location.search);
  if (p.get('q')) { state.q = p.get('q').toLowerCase(); search.value = p.get('q'); }
  if (p.get('diff')) state.filter = 'diff:' + p.get('diff');
  if (p.get('tag')) state.filter = 'tag:' + p.get('tag');
  if (sorters[p.get('sort')]) { state.sort = p.get('sort'); sort.value = state.sort; }
  update();
})();
