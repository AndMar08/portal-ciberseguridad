// Biblioteca de comandos. Solo lectura: se copian para ejecutar en el equipo del usuario.
(() => {
  const caja = $('t-cmd'); if (!caja) return;
  let fases = null;
  const copiar = (btn, t) => { navigator.clipboard.writeText(t).then(() => { const v = btn.textContent; btn.textContent = 'Copiado'; setTimeout(() => { btn.textContent = v; }, 2000); }, () => { btn.textContent = 'Copia a mano'; }); };
  const pinta = () => {
    const q = sinAcento(($('q-cmd').value || '').trim());
    const vis = fases.map(f => ({ ...f, comandos: f.comandos.filter(c => !q || sinAcento(`${f.fase} ${c.t} ${c.c} ${c.para} ${c.leer}`).includes(q)) })).filter(f => f.comandos.length);
    if (!vis.length) { caja.innerHTML = '<p>Nada coincide con esa búsqueda.</p>'; return; }
    caja.innerHTML = vis.map(f => `<section class="cmd-fase"><h2>${esc(f.fase)}</h2><p class="nota">${esc(f.idea)}</p>${f.comandos.map(c => `<div class="cmd"><div class="cmd-top"><b>${esc(c.t)}</b><button type="button" class="sec cmd-cop">Copiar</button></div><pre class="cod">${esc(c.c)}</pre><p><b>Para qué:</b> ${esc(c.para)}</p><p><b>Cómo leerlo:</b> ${esc(c.leer)}</p></div>`).join('')}</section>`).join('');
    caja.querySelectorAll('.cmd').forEach(d => { const code = d.querySelector('pre').textContent; d.querySelector('.cmd-cop').addEventListener('click', e => copiar(e.target, code)); });
  };
  fetch('data/comandos.json', { cache: 'no-cache' }).then(r => r.json()).then(d => { fases = d.fases; $('q-cmd').addEventListener('input', pinta); pinta(); }).catch(() => { caja.innerHTML = '<p>No se pudieron cargar los comandos. Recarga la página.</p>'; });
})();
