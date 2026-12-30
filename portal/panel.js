// Panel personalizable: elegir, ocultar y ordenar las cajitas. Se guarda en este navegador.
(() => {
  const cont = $('cajas-panel'); if (!cont) return;
  const arts = [...cont.querySelectorAll('article[data-caja]')];
  const titulo = a => (a.querySelector('h2')?.textContent || a.dataset.caja).trim();
  const TODAS = arts.map(a => a.dataset.caja);
  const leeCfg = () => { try { const c = JSON.parse(guarda.lee('panel') || '{}'); return { orden: Array.isArray(c.orden) ? c.orden : [], ocultas: Array.isArray(c.ocultas) ? c.ocultas : [] }; } catch { return { orden: [], ocultas: [] }; } };
  let cfg = leeCfg();
  const guardaCfg = () => guarda.pon('panel', JSON.stringify(cfg));
  const orden = () => { const o = cfg.orden.filter(k => TODAS.includes(k)); return [...o, ...TODAS.filter(k => !o.includes(k))]; };
  function aplica() {
    const o = orden();
    o.forEach(k => { const a = arts.find(x => x.dataset.caja === k); if (a) { cont.appendChild(a); a.hidden = cfg.ocultas.includes(k) && !editando; a.classList.toggle('oculta-edit', cfg.ocultas.includes(k)); } });
  }
  let editando = false;
  function pintaControles() {
    arts.forEach(a => {
      a.querySelector('.caja-ctrl')?.remove();
      if (!editando) return;
      const k = a.dataset.caja, vis = !cfg.ocultas.includes(k), c = document.createElement('div'); c.className = 'caja-ctrl';
      c.innerHTML = `<label><input type="checkbox" ${vis ? 'checked' : ''}> Mostrar</label><span><button type="button" aria-label="Subir">↑</button><button type="button" aria-label="Bajar">↓</button></span>`;
      c.querySelector('input').addEventListener('change', e => { cfg.ocultas = e.target.checked ? cfg.ocultas.filter(x => x !== k) : [...new Set([...cfg.ocultas, k])]; guardaCfg(); aplica(); });
      const [sub, baj] = c.querySelectorAll('button');
      const mueve = dir => { const o = orden(), i = o.indexOf(k), j = i + dir; if (j < 0 || j >= o.length) return; [o[i], o[j]] = [o[j], o[i]]; cfg.orden = o; guardaCfg(); aplica(); pintaControles(); };
      sub.addEventListener('click', () => mueve(-1)); baj.addEventListener('click', () => mueve(1));
      a.prepend(c);
    });
    arts.forEach(a => { a.draggable = editando; });
  }
  // Arrastrar y soltar para reordenar (en modo personalizar)
  let arrastrado = null;
  cont.addEventListener('dragstart', e => { const a = e.target.closest('article[data-caja]'); if (!a || !editando) return; arrastrado = a.dataset.caja; a.classList.add('arrastrando'); e.dataTransfer.effectAllowed = 'move'; });
  cont.addEventListener('dragend', e => { const a = e.target.closest('article[data-caja]'); a && a.classList.remove('arrastrando'); cont.querySelectorAll('.sobre').forEach(x => x.classList.remove('sobre')); arrastrado = null; });
  cont.addEventListener('dragover', e => { if (!editando || !arrastrado) return; e.preventDefault(); const a = e.target.closest('article[data-caja]'); cont.querySelectorAll('.sobre').forEach(x => x.classList.remove('sobre')); if (a && a.dataset.caja !== arrastrado) a.classList.add('sobre'); });
  cont.addEventListener('drop', e => {
    if (!editando || !arrastrado) return; e.preventDefault();
    const a = e.target.closest('article[data-caja]'); if (!a || a.dataset.caja === arrastrado) return;
    const o = orden(), from = o.indexOf(arrastrado); o.splice(from, 1); const to = o.indexOf(a.dataset.caja); o.splice(to, 0, arrastrado);
    cfg.orden = o; guardaCfg(); aplica(); pintaControles();
  });
  $('pan-edit').addEventListener('click', () => {
    editando = !editando; cont.classList.toggle('editando', editando);
    $('pan-edit').textContent = editando ? 'Listo' : 'Personalizar panel';
    $('pan-ayuda').hidden = !editando; $('pan-reset').hidden = !editando;
    aplica(); pintaControles();
  });
  $('pan-reset').addEventListener('click', () => { cfg = { orden: [], ocultas: [] }; guardaCfg(); aplica(); pintaControles(); });
  aplica();
})();
