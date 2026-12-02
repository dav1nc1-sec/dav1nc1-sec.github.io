// Writeup page helpers: contents sidebar, copy buttons on code blocks,
// and side-scrolling wrappers for wide tables.
(function () {
  const prose = document.querySelector('.prose');
  if (!prose) return;

  // Contents: built from the h2 headings kramdown gives ids to.
  const headings = [...prose.querySelectorAll('h2[id]')];
  const toc = document.querySelector('.toc');
  const list = document.getElementById('toc-list');
  if (toc && list && headings.length >= 3) {
    const links = headings.map((h) => {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = '#' + h.id;
      a.textContent = h.textContent;
      li.appendChild(a);
      list.appendChild(li);
      return a;
    });
    toc.hidden = false;

    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const i = headings.indexOf(entry.target);
        links.forEach((l, j) => l.classList.toggle('is-active', j === i));
      });
    }, { rootMargin: '-80px 0px -70% 0px' });
    headings.forEach((h) => observer.observe(h));
  }

  // Copy buttons and a language label on every code block.
  prose.querySelectorAll('pre').forEach((pre) => {
    const block = pre.closest('div.highlighter-rouge') || pre;
    if (block.parentElement.classList.contains('code-block')) return;
    const wrap = document.createElement('div');
    wrap.className = 'code-block';
    block.parentNode.insertBefore(wrap, block);
    wrap.appendChild(block);

    const lang = [...block.classList].find((c) => c.startsWith('language-'));
    if (lang && lang !== 'language-plaintext') {
      const tag = document.createElement('span');
      tag.className = 'code-lang';
      tag.textContent = lang.replace('language-', '');
      wrap.appendChild(tag);
    }

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = 'Copy';
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(pre.innerText.replace(/\n$/, ''));
        btn.textContent = 'Copied';
        btn.classList.add('is-done');
      } catch {
        btn.textContent = 'Failed';
      }
      setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('is-done'); }, 1500);
    });
    wrap.appendChild(btn);
  });

  // Wide tables scroll sideways instead of stretching the page.
  prose.querySelectorAll('table').forEach((table) => {
    if (table.parentElement.classList.contains('table-scroll')) return;
    const wrap = document.createElement('div');
    wrap.className = 'table-scroll';
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
  });
})();
