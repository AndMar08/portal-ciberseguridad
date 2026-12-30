// Lluvia de caracteres estilo Matrix: canvas TRANSPARENTE con estelas por columna,
// para que se vea cayendo detrás del contenido (paneles translúcidos). Apagable.
// Respeta prefers-reduced-motion y no toca la lógica del portal.
(function () {
  const c = document.getElementById('lluvia');
  if (!c || !c.getContext) return;
  const g = c.getContext('2d');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const KEY = 'lluvia', btn = document.getElementById('lluvia-btn');
  const quiere = () => { const v = localStorage.getItem(KEY); return v == null ? !reduce : v === '1'; };
  const CH = 'ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇ0123456789<>/*+=$#{}∞≡'.split('');
  const PASO = 18, LEN = 10; // tamaño de celda y largo de la estela
  let cols = 0, col = [], W = 0, H = 0, raf = 0, corriendo = false, ultimo = 0;
  const glifo = () => CH[Math.random() * CH.length | 0];
  function medir() {
    W = c.width = innerWidth; H = c.height = innerHeight;
    cols = Math.ceil(W / PASO);
    col = Array.from({ length: cols }, () => nueva(true));
  }
  function nueva(inicial) {
    const filas = H / PASO;
    return {
      // y va en CELAS (no px): inicial → repartidas por toda la pantalla; reinicio → justo encima
      y: inicial ? Math.random() * (filas + LEN) - LEN : -LEN - Math.random() * 18,
      v: 0.4 + Math.random() * 0.8,                           // velocidad en celdas/frame
      cel: -1,
      estela: Array.from({ length: LEN }, glifo)
    };
  }
  function dibuja() {
    g.clearRect(0, 0, W, H);                                  // canvas transparente: sin fondo oscuro acumulado
    g.font = PASO - 2 + 'px monospace'; g.textBaseline = 'top';
    for (let i = 0; i < cols; i++) {
      const d = col[i]; d.y += d.v;
      const cel = Math.floor(d.y);
      if (cel !== d.cel) { d.cel = cel; d.estela.unshift(glifo()); d.estela.pop(); } // avanza un carácter
      const x = i * PASO;
      for (let k = 0; k < LEN; k++) {
        const yy = (cel - k) * PASO;
        if (yy < -PASO || yy > H) continue;
        if (k === 0) { g.fillStyle = 'rgba(214,255,224,.95)'; }          // cabeza clara
        else { g.fillStyle = 'rgba(53,208,127,' + (0.85 * (1 - k / LEN)).toFixed(3) + ')'; } // cola que se apaga
        g.fillText(d.estela[k], x, yy);
      }
      if ((cel - LEN) * PASO > H) col[i] = nueva(false);     // se reinicia al salir por abajo
    }
  }
  function bucle(ts) { if (!corriendo) return; if (ts - ultimo > 40) { dibuja(); ultimo = ts; } raf = requestAnimationFrame(bucle); }
  function arranca() { if (corriendo) return; medir(); corriendo = true; c.hidden = false; raf = requestAnimationFrame(bucle); }
  function para() { corriendo = false; cancelAnimationFrame(raf); c.hidden = true; if (W) g.clearRect(0, 0, W, H); }
  addEventListener('resize', () => { if (corriendo) medir(); });
  document.addEventListener('visibilitychange', () => { if (document.hidden) cancelAnimationFrame(raf); else if (corriendo) raf = requestAnimationFrame(bucle); });
  function sync() { const on = quiere(); if (on) arranca(); else para(); if (btn) btn.textContent = on ? '✦ Apagar lluvia Matrix' : '✦ Lluvia Matrix'; }
  if (btn) btn.addEventListener('click', () => { localStorage.setItem(KEY, quiere() ? '0' : '1'); sync(); });
  sync();
})();
