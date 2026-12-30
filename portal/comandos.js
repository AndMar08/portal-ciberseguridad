// Generador y biblioteca de comandos. Solo lectura: se copian para ejecutar en el equipo del usuario.
(() => {
  const caja = $('t-cmd'); if (!caja) return;
  let data = null;
  const est = { caja: guarda.lee('gen-caja') || 'negra', obj: '' };
  const limpiaObj = o => { o = o.trim().replace(/^https?:\/\//i, '').replace(/\s/g, ''); const m = o.match(/^([\w.:-]+)(\/\d{1,3})?/); return m ? m[1] + (m[2] || '') : ''; };
  const pon = (txt, obj) => obj ? txt.replace(/OBJETIVO/g, obj) : txt;
  const copiar = (btn, t) => { navigator.clipboard.writeText(t).then(() => { const v = btn.textContent; btn.textContent = 'Copiado'; setTimeout(() => { btn.textContent = v; }, 2000); }, () => { btn.textContent = 'Copia a mano'; }); };

  const pinta = () => {
    const q = sinAcento(($('q-cmd').value || '').trim()), obj = est.obj, waf = $('g-waf').checked;
    const fases = data.fases.map(f => ({ ...f, comandos: f.comandos
      .filter(c => c.cajas.includes(est.caja))
      .filter(c => !q || sinAcento(`${f.fase} ${c.t} ${c.c} ${c.para} ${c.leer}`).includes(q))
    })).filter(f => f.comandos.length);
    if (!fases.length) { caja.innerHTML = '<p>Nada coincide. Prueba con otro tipo de prueba o borra la búsqueda.</p>'; return; }
    const tope = obj ? '' : '<p class="nota aviso-obj">Escribe el objetivo arriba y los comandos saldrán listos con ese dominio o IP.</p>';
    caja.innerHTML = tope + fases.map(f => `<section class="cmd-fase"><h2>${esc(f.fase)}</h2><p class="nota">${esc(f.idea)}</p>${f.comandos.map(c => {
      const cmd = pon(c.c, obj), wafCmd = c.waf ? pon(c.waf, obj) : '';
      return `<div class="cmd"><div class="cmd-top"><b>${esc(c.t)}</b><button type="button" class="sec cmd-cop">Copiar</button></div>`
        + `<pre class="cod">${esc(cmd)}</pre>`
        + `<p><b>Para qué:</b> ${esc(c.para)}</p><p><b>Cómo leerlo:</b> ${esc(c.leer)}</p>`
        + (waf && c.waf ? `<p class="aviso-waf"><b>Con WAF o firewall:</b> ${esc(wafCmd)}</p>` : '')
        + (waf && c.edr ? `<p class="aviso-edr"><b>EDR/XDR:</b> ${esc(c.edr)}</p>` : '')
        + `</div>`;
    }).join('')}</section>`).join('');
    caja.querySelectorAll('.cmd').forEach(d => { const code = d.querySelector('pre').textContent; d.querySelector('.cmd-cop').addEventListener('click', e => copiar(e.target, code)); });
  };

  const pintaCajas = () => {
    $('g-cajas').innerHTML = Object.entries(data.cajas).map(([k, v]) =>
      `<label class="radio"><input type="radio" name="caja" value="${k}"${k === est.caja ? ' checked' : ''}> ${esc(v.nombre)}</label>`).join('');
    $('g-caja-desc').textContent = data.cajas[est.caja].desc;
    $('g-cajas').querySelectorAll('input').forEach(r => r.addEventListener('change', e => { est.caja = e.target.value; guarda.pon('gen-caja', est.caja); $('g-caja-desc').textContent = data.cajas[est.caja].desc; pinta(); }));
  };

  fetch('data/comandos.json', { cache: 'no-cache' }).then(r => r.json()).then(d => {
    data = d; pintaCajas();
    if (d.cidr) { const c = d.cidr, cont = document.createElement('details'); cont.className = 'guia cidr';
      cont.innerHTML = `<summary>${esc(c.titulo)}</summary><p class="nota">${esc(c.intro)}</p><table class="stack"><thead><tr><th>Red</th><th>Cubre</th><th>Ejemplo</th></tr></thead><tbody>${c.filas.map(r => `<tr><td data-l="Red"><b>${esc(r[0])}</b></td><td data-l="Cubre">${esc(r[1])}</td><td data-l="Ejemplo">${esc(r[2])}</td></tr>`).join('')}</tbody></table><p class="nota">${esc(c.nota)}</p>`;
      $('f-gen').after(cont); }
    $('g-obj').addEventListener('input', e => { est.obj = limpiaObj(e.target.value); pinta(); });
    $('g-waf').addEventListener('change', pinta);
    $('q-cmd').addEventListener('input', pinta);
    pinta();
  }).catch(() => { caja.innerHTML = '<p>No se pudieron cargar los comandos. Recarga la página.</p>'; });
})();
