// Lluvia de caracteres estilo Matrix: fondo animado, sutil y apagable.
// Respeta prefers-reduced-motion y no toca la lógica del portal.
(function () {
  const c = document.getElementById('lluvia');
  if (!c || !c.getContext) return;
  const g = c.getContext('2d');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const KEY = 'lluvia', btn = document.getElementById('lluvia-btn');
  const quiere = () => { const v = localStorage.getItem(KEY); return v == null ? !reduce : v === '1'; };
  const CH = 'ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂ0123456789<>/*+=$#{}'.split('');
  const PASO = 16;
  let cols = 0, gotas = [], W = 0, H = 0, raf = 0, corriendo = false, ultimo = 0;
  function medir() { W = c.width = innerWidth; H = c.height = innerHeight; cols = Math.ceil(W / PASO); gotas = Array(cols).fill(0).map(() => Math.random() * H / PASO | 0); }
  function dibuja() {
    g.fillStyle = 'rgba(10,15,10,.10)'; g.fillRect(0, 0, W, H);
    g.font = '15px monospace';
    for (let i = 0; i < cols; i++) {
      const t = CH[Math.random() * CH.length | 0], y = gotas[i] * PASO;
      g.fillStyle = Math.random() > 0.92 ? '#c8ffe0' : '#35d07f'; // cabeza más brillante de vez en cuando
      g.fillText(t, i * PASO, y);
      if (y > H && Math.random() > 0.975) gotas[i] = 0; else gotas[i]++;
    }
  }
  function bucle(ts) { if (!corriendo) return; if (ts - ultimo > 45) { dibuja(); ultimo = ts; } raf = requestAnimationFrame(bucle); }
  function arranca() { if (corriendo) return; medir(); corriendo = true; c.hidden = false; raf = requestAnimationFrame(bucle); }
  function para() { corriendo = false; cancelAnimationFrame(raf); c.hidden = true; if (W) g.clearRect(0, 0, W, H); }
  addEventListener('resize', () => { if (corriendo) medir(); });
  document.addEventListener('visibilitychange', () => { if (document.hidden) cancelAnimationFrame(raf); else if (corriendo) raf = requestAnimationFrame(bucle); });
  function sync() { const on = quiere(); if (on) arranca(); else para(); if (btn) btn.textContent = on ? '✦ Apagar lluvia Matrix' : '✦ Lluvia Matrix'; }
  if (btn) btn.addEventListener('click', () => { localStorage.setItem(KEY, quiere() ? '0' : '1'); sync(); });
  sync();
})();
