/* OutboundAuth mobile navigation toggle (shared across all pages) */
(function () {
  var btn = document.querySelector('.nav-toggle');
  var nav = document.querySelector('.topnav');
  if (!btn || !nav) return;

  /* Header nav update (20 Dec 2026): add Calculator after Tools,
     rename MCP to Agents pointing at /agents. Idempotent. */
  var links = nav.querySelectorAll('a');
  var toolsLink = null;
  links.forEach(function (a) {
    var text = (a.textContent || '').trim();
    if (text === 'Tools') toolsLink = a;
    if (text === 'MCP') {
      a.textContent = 'Agents';
      a.setAttribute('href', '/agents');
    }
  });
  if (toolsLink && !nav.querySelector('a[href="/cold-email-calculator"]')) {
    var calc = document.createElement('a');
    calc.setAttribute('href', '/cold-email-calculator');
    calc.textContent = 'Calculator';
    if (window.location.pathname.replace(/\/$/, '') === '/cold-email-calculator') {
      calc.setAttribute('aria-current', 'page');
    }
    toolsLink.insertAdjacentElement('afterend', calc);
  }

  function setOpen(open) {
    nav.classList.toggle('open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  btn.addEventListener('click', function () {
    setOpen(!nav.classList.contains('open'));
  });

  nav.addEventListener('click', function (e) {
    if (e.target && e.target.closest && e.target.closest('a')) {
      setOpen(false);
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') setOpen(false);
  });
})();
