// OSINT y exposición: el portal consulta y MUESTRA los resultados aquí mismo,
// con fuentes públicas que no piden clave ni pago (DNS, registro del dominio,
// subdominios por certificados, historial del sitio, puertos y fallas conocidas).
// Lo encontrado se puede guardar como hallazgo del proyecto. Solo Google y las
// consultas de filtraciones se abren fuera, porque no permiten traer el resultado
// sin una clave de pago; esos botones lo dicen.
(function () {
  const $ = id => document.getElementById(id);
  const enc = encodeURIComponent;
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const g = q => 'https://www.google.com/search?q=' + enc(q);
  const tipoDe = t => /@/.test(t) ? 'correo' : /^\d{1,3}(\.\d{1,3}){3}$/.test(String(t).trim()) ? 'ip' : 'dominio';
  const limpia = t => String(t || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();

  // ---- Fuentes que SÍ se abren fuera (no dejan traer el resultado sin clave de pago) ----
  function grupos(raw) {
    const q = String(raw || '').trim(), tipo = tipoDe(q), d = limpia(q);
    const GG = [], DW = [];
    if (tipo === 'dominio') {
      GG.push(
        ['Documentos', g('site:' + d + ' (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)')],
        ['Paneles de acceso', g('site:' + d + ' (inurl:login OR inurl:admin OR intitle:login)')],
        ['Copias de seguridad', g('site:' + d + ' (ext:bak OR ext:old OR ext:sql OR ext:zip OR inurl:backup)')],
        ['Directorios abiertos', g('site:' + d + ' intitle:"index of"')],
        ['Errores expuestos', g('site:' + d + ' ("sql syntax" OR "warning:" OR "fatal error")')],
        ['Config / credenciales', g('site:' + d + ' (ext:env OR ext:ini OR ext:conf OR ext:log)')],
        ['Menciones en GitHub', 'https://github.com/search?q=' + enc(d) + '&type=code']
      );
    } else {
      GG.push(['Buscar en Google', g('"' + q + '"')], ['Menciones en GitHub', 'https://github.com/search?q=' + enc(q) + '&type=code']);
    }
    DW.push(
      ['Have I Been Pwned', 'https://haveibeenpwned.com/'],
      ['Mozilla Monitor', 'https://monitor.mozilla.org/'],
      ['Ransomware.live (víctimas)', 'https://www.ransomware.live/']
    );
    return { tipo, GG, DW };
  }
  window.__osintGrupos = grupos; // para pruebas automáticas

  const chip = ([t, href]) => `<a class="chip-os" target="_blank" rel="noopener noreferrer" href="${href}">${esc(t)} ↗</a>`;

  // ---- Consultas que el portal trae y muestra aquí ----
  const trae = async (url, opt) => { const c = new AbortController(); const to = setTimeout(() => c.abort(), 12000); try { const r = await fetch(url, { signal: c.signal, ...(opt || {}) }); if (!r.ok) throw new Error('http ' + r.status); return await r.json(); } finally { clearTimeout(to); } };

  async function dns(d) {
    const tipos = ['A', 'AAAA', 'MX', 'NS', 'TXT'], out = {};
    await Promise.all(tipos.map(async t => { try { const j = await trae(`https://dns.google/resolve?name=${enc(d)}&type=${t}`); out[t] = (j.Answer || []).map(a => a.data); } catch { out[t] = null; } }));
    return out;
  }
  async function registro(d) { // RDAP: registro del dominio
    try {
      const j = await trae('https://rdap.org/domain/' + enc(d));
      const ev = Object.fromEntries((j.events || []).map(e => [e.eventAction, e.eventDate]));
      const reg = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
      const nombre = reg && reg.vcardArray && reg.vcardArray[1] ? (reg.vcardArray[1].find(x => x[0] === 'fn') || [])[3] : '';
      return { creado: ev.registration, expira: ev.expiration, cambio: ev.lastChanged, registrador: nombre, ns: (j.nameservers || []).map(n => n.ldhName), estados: j.status };
    } catch (e) { return { error: true }; }
  }
  async function subdominios(d) { // crt.sh (puede bloquear por CORS)
    try {
      const j = await trae('https://crt.sh/?q=' + enc('%.' + d) + '&output=json');
      const set = new Set(); j.forEach(x => String(x.name_value || '').split('\n').forEach(n => { n = n.trim().toLowerCase(); if (n && !n.startsWith('*')) set.add(n); }));
      return { lista: [...set].sort().slice(0, 60), total: set.size };
    } catch { return { error: true }; }
  }
  async function historial(d) { // urlscan.io
    try {
      const j = await trae('https://urlscan.io/api/v1/search/?q=domain:' + enc(d) + '&size=10');
      return { total: j.total, urls: (j.results || []).map(r => r.page && r.page.url).filter(Boolean).slice(0, 8) };
    } catch { return { error: true }; }
  }
  async function exposicion(ips) { // Shodan InternetDB por IP
    const out = [];
    for (const ip of ips.slice(0, 3)) { try { const j = await trae('https://internetdb.shodan.io/' + enc(ip)); out.push({ ip, puertos: j.ports || [], cves: j.vulns || [], hostnames: j.hostnames || [] }); } catch { out.push({ ip, error: true }); } }
    return out;
  }

  const guardaBtn = (id, titulo, sev, donde, extra) => `<button type="button" class="sec os-guardar" data-h="${esc(JSON.stringify({ titulo, sev, donde, ...extra }))}">Guardar como hallazgo</button>`;

  function bloque(tit, cuerpo) { return `<div class="os-grupo"><h3>${esc(tit)}</h3>${cuerpo}</div>`; }

  async function consulta(raw) {
    const cont = $('os-res'); const q = String(raw || '').trim(); const tipo = tipoDe(q); const d = limpia(q);
    if (tipo === 'correo') { cont.innerHTML = `<p class="aviso-os">Para un correo, las filtraciones solo se consultan en el sitio del servicio (necesitan clave para traerlas aquí).</p>` + bloqueExterno(grupos(q)); return; }
    cont.innerHTML = `<p class="nota">Consultando <b>${esc(d)}</b> en fuentes públicas (sin clave)…</p>`;
    const [reg, dnsr, hist] = await Promise.all([registro(d), dns(d), historial(d)]);
    const ips = (dnsr.A || []).concat(dnsr.AAAA || []);
    const [subs, exp] = await Promise.all([subdominios(d), ips.length ? exposicion(dnsr.A || []) : Promise.resolve([])]);

    let html = `<p class="aviso-os">Estas consultas salen a servicios de terceros (Google DNS, RDAP, crt.sh, urlscan, Shodan). Úsalo solo en objetivos tuyos o con autorización.</p>`;

    // Registro
    if (!reg.error && (reg.creado || reg.registrador)) {
      html += bloque('Registro del dominio', `<table class="os-tabla"><tbody>` +
        [['Registrador', reg.registrador], ['Creado', reg.creado], ['Expira', reg.expira], ['Último cambio', reg.cambio], ['Servidores', (reg.ns || []).join(', ')], ['Estado', (reg.estados || []).join(', ')]]
          .filter(r => r[1]).map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td></tr>`).join('') + `</tbody></table>` +
        guardaBtn('reg', 'Registro del dominio ' + d, 'Informativa', d, { desc: `Registrador: ${reg.registrador || '—'}. Creado: ${reg.creado || '—'}. Expira: ${reg.expira || '—'}.`, origen: 'OSINT (RDAP)' }));
    } else html += bloque('Registro del dominio', `<p class="nota">No se pudo traer el registro (RDAP). <a class="chip-os" target="_blank" rel="noopener noreferrer" href="https://rdap.org/domain/${enc(d)}">Abrir en RDAP ↗</a></p>`);

    // DNS
    const filasDns = ['A', 'AAAA', 'MX', 'NS', 'TXT'].filter(t => (dnsr[t] || []).length).map(t => `<tr><td>${t}</td><td>${esc((dnsr[t] || []).join(', '))}</td></tr>`).join('');
    html += bloque('DNS', filasDns ? `<table class="os-tabla"><tbody>${filasDns}</tbody></table>` + guardaBtn('dns', 'Registros DNS de ' + d, 'Informativa', d, { desc: ['A', 'AAAA', 'MX', 'NS', 'TXT'].filter(t => (dnsr[t] || []).length).map(t => `${t}: ${(dnsr[t] || []).join(', ')}`).join(' · '), origen: 'OSINT (DNS)' }) : `<p class="nota">Sin registros DNS legibles.</p>`);

    // Exposición (Shodan InternetDB)
    if (exp.length) {
      const cuerpo = exp.map(e => e.error ? `<p class="nota">${esc(e.ip)}: no se pudo consultar.</p>` : `<p><b>${esc(e.ip)}</b>${e.hostnames.length ? ' (' + esc(e.hostnames.join(', ')) + ')' : ''}<br>Puertos: ${e.puertos.length ? esc(e.puertos.join(', ')) : '—'}${e.cves.length ? `<br><span class="sev-alta">Fallas conocidas (${e.cves.length}): ${esc(e.cves.slice(0, 10).join(', '))}</span>` : ''}</p>`).join('');
      const conCve = exp.filter(e => (e.cves || []).length);
      html += bloque('Puertos y fallas conocidas (Shodan InternetDB)', cuerpo + exp.filter(e => !e.error).map(e => guardaBtn('exp', `Exposición de ${e.ip}`, e.cves.length ? 'Media' : 'Informativa', e.ip, { desc: `Puertos abiertos: ${e.puertos.join(', ') || '—'}.${e.cves.length ? ' Fallas conocidas: ' + e.cves.join(', ') + '.' : ''}`, origen: 'OSINT (Shodan InternetDB)', refs: e.cves })).join(''));
    }

    // Subdominios
    if (!subs.error) html += bloque('Subdominios (certificados, crt.sh)', `<p>${subs.total} subdominio(s) en certificados. Primeros:</p><ul class="os-lista">${subs.lista.map(s => `<li>${esc(s)}</li>`).join('')}</ul>` + guardaBtn('sub', `Subdominios de ${d} (${subs.total})`, 'Informativa', d, { desc: subs.lista.slice(0, 40).join(', '), origen: 'OSINT (crt.sh)' }));
    else html += bloque('Subdominios (certificados)', `<p class="nota">No se pudo traer crt.sh desde el navegador. <a class="chip-os" target="_blank" rel="noopener noreferrer" href="https://crt.sh/?q=${enc('%.' + d)}">Abrir en crt.sh ↗</a></p>`);

    // Historial
    if (!hist.error && (hist.urls || []).length) html += bloque('Historial del sitio (urlscan.io)', `<p>${hist.total} análisis anteriores. Direcciones vistas:</p><ul class="os-lista">${hist.urls.map(u => `<li>${esc(u)}</li>`).join('')}</ul>` + guardaBtn('hist', `Historial de ${d} en urlscan`, 'Informativa', d, { desc: `${hist.total} análisis previos. Ejemplos: ${hist.urls.slice(0, 5).join(', ')}`, origen: 'OSINT (urlscan)' }));

    // Lo que se abre fuera
    html += bloqueExterno(grupos(q));
    cont.innerHTML = html;
    cont.querySelectorAll('.os-guardar').forEach(b => b.addEventListener('click', () => {
      try {
        const h = JSON.parse(b.dataset.h);
        const hall = Motor.hallazgo(h.titulo, h.sev, h.donde, h.origen || 'OSINT', { desc: h.desc, refs: h.refs });
        const r = window.agregaHallazgos(hall);
        const p = window.proyectoActual();
        b.textContent = r.n ? `Guardado en «${p.nombre}» ✓` : 'Ya estaba guardado';
        b.disabled = true;
      } catch { b.textContent = 'No se pudo guardar'; }
    }));
  }

  function bloqueExterno(G) {
    return bloque('Google · búsquedas armadas (se abren en Google)', `<p class="nota">Google no permite traer los resultados sin una clave de pago, así que estos botones <b>abren la búsqueda en Google</b> en otra pestaña.</p><div class="chips-os">${G.GG.map(chip).join('')}</div>`)
      + bloque('Filtraciones / Dark Web (se abren en el servicio)', `<p class="nota">Se consultan en el sitio del servicio (necesitan clave para traerlas aquí). Servicios legítimos de exposición; no entramos a mercados ni foros.</p><div class="chips-os">${G.DW.map(chip).join('')}</div>`);
  }

  function pinta() {
    const cont = $('os-res'); if (!cont) return;
    const raw = $('os-obj').value;
    if (!String(raw || '').trim()) { cont.innerHTML = '<p class="nota">Escribe un dominio, IP, empresa o correo y pulsa «Consultar».</p>'; return; }
    consulta(raw).catch(() => { cont.innerHTML = '<p class="nota">No se pudo completar la consulta. Revisa tu conexión e inténtalo otra vez.</p>'; });
  }
  if ($('os-prep')) $('os-prep').addEventListener('click', pinta);
  if ($('os-obj')) $('os-obj').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); pinta(); } });
})();
