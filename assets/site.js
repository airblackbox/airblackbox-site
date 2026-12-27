// Draws this page's own SHA-256 fingerprint as a flight trace under the top bar.
(async () => {
  const box = document.querySelector('.fr-trace path'); if (!box || !window.crypto || !crypto.subtle) return;
  const copy = document.body.cloneNode(true); copy.querySelectorAll('script,style,.fr-top,.fr-foot').forEach(e => e.remove());
  const words = copy.textContent.replace(/\s+/g, ' ').trim();
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(words)))].map(b => b.toString(16).padStart(2, '0')).join('');
  box.setAttribute('d', [...hash].map((c, i) => (i ? 'L' : 'M') + i + ' ' + (15 - parseInt(c, 16))).join(''));
  box.closest('.fr-trace').title = 'SHA-256 fingerprint of this page: ' + hash;
})();
