const $ = i => document.getElementById(i);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const sinAcento = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
const desactiva = u => u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
const reactiva = u => u.trim().replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)/g, '.').replace(/\[:\]/g, ':');
const local = s => { const [a, m, d] = s.split('-').map(Number); return new Date(a, m - 1, d); };
const fecha = s => s ? local(s.slice(0, 10)).toLocaleDateString('es', { day: 'numeric', month: 'short', year: 'numeric' }) : '';
const momento = s => s ? new Date(s).toLocaleString('es', { dateStyle: 'medium', timeStyle: 'short' }) : 'nunca';
const hoy = new Date(); hoy.setHours(0, 0, 0, 0);
const hace = s => Math.round((hoy - local(s)) / 864e5);
const nvd = id => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
const pct = v => v == null ? 'sin dato' : (v * 100).toLocaleString('es', { maximumFractionDigits: 1 }) + ' %';
const repoOk = r => /^[\w.-]+\/[\w.-]+$/.test(r || '');

// Tabla paginada: columnas [título, función que devuelve HTML ya escapado]
function tabla(caja, cols, filas, vacio, tam = 25) {
  let n = tam;
  const pinta = () => {
    if (!filas.length) { caja.innerHTML = `<p>${esc(vacio)}</p>`; return; }
    caja.innerHTML = `<table class="stack"><thead><tr>${cols.map(c => `<th scope="col">${c[0]}</th>`).join('')}</tr></thead><tbody>${
      filas.slice(0, n).map(f => `<tr>${cols.map(c => `<td data-l="${c[0]}"><div>${c[1](f)}</div></td>`).join('')}</tr>`).join('')
    }</tbody></table><div class="mas"><span>${Math.min(n, filas.length).toLocaleString('es')} de ${filas.length.toLocaleString('es')}</span>${n < filas.length ? '<button class="sec" type="button">Ver más</button>' : ''}</div>`;
    caja.querySelector('button')?.addEventListener('click', () => { n += tam; pinta(); });
  };
  pinta();
}

const MARCAS = ['paypal', 'microsoft', 'office365', 'outlook', 'apple', 'icloud', 'google', 'gmail', 'facebook', 'instagram', 'whatsapp', 'netflix', 'amazon', 'bancolombia', 'davivienda', 'nequi', 'daviplata', 'santander', 'bbva', 'dhl', 'fedex', 'binance', 'metamask', 'coinbase', 'steam'];
const HOSTING = /\.(pages\.dev|workers\.dev|web\.app|firebaseapp\.com|vercel\.app|netlify\.app|github\.io|blogspot\.com|weebly\.com|wixsite\.com|webflow\.io|duckdns\.org|ngrok\.io|ngrok-free\.app|r2\.dev|trycloudflare\.com)$/;
const ACORTA = /^(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|shorturl\.at|rebrand\.ly)$/;

function senales(u, crudo) {
  const s = [], h = u.hostname;
  if (/^[\d.]+$/.test(h) || h.startsWith('[')) s.push('Usa una dirección IP en vez de un nombre de dominio.');
  if (u.username || u.password) s.push(`Lleva texto antes de una @: el sitio real es ${desactiva(h)}.`);
  if (/(^|\.)xn--/.test(h)) s.push('El dominio tiene caracteres especiales que pueden imitar a otro.');
  const m = MARCAS.find(b => h.includes(b) && !new RegExp(`(^|\\.)${b}\\.(com|net|co|es|com\\.co|com\\.mx)$`).test(h));
  if (m) s.push(`Menciona «${m}», pero no es su dominio habitual.`);
  if (HOSTING.test(h)) s.push('Está en un alojamiento gratuito, muy usado para phishing.');
  if (ACORTA.test(h)) s.push('Es un enlace acortado y oculta el destino.');
  if (/\.(zip|mov|top|xyz|icu|cfd|sbs|click|shop|cyou|rest|tk|ml|ga|cf|gq)$/.test(h)) s.push('Su terminación de dominio es frecuente en campañas maliciosas.');
  if (/\.(exe|scr|js|vbs|hta|bat|cmd|ps1|msi|apk|iso|lnk|jar)$/i.test(u.pathname)) s.push('Descarga directamente un archivo ejecutable.');
  if (h.split('.').length > 5) s.push('Tiene demasiados subdominios.');
  if (u.port) s.push(`Usa un puerto poco común (${u.port}).`);
  if (u.protocol === 'http:' && /^http:/i.test(crudo)) s.push('No usa cifrado (http).');
  return s;
}

const clave = u => { try { const x = new URL(u); return x.host + x.pathname.replace(/\/$/, '') + x.search; } catch { return u; } };
function validador(lista, analisis) {
  const porUrl = new Map(lista.map(f => [clave(f.url), f])), porHost = new Map();
  for (const f of lista) try { const h = new URL(f.url).hostname; porHost.set(h, (porHost.get(h) || 0) + 1); } catch {}
  $('f-url').addEventListener('submit', e => {
    e.preventDefault();
    const crudo = reactiva($('url').value); let u;
    try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(crudo) ? crudo : 'http://' + crudo); if (!/^https?:$/.test(u.protocol) || !/[.\]]/.test(u.hostname)) throw 0; }
    catch { $('res').innerHTML = '<div><h3>Eso no parece una URL</h3>Escribe algo como https://ejemplo.com/acceso.</div>'; return; }
    const exacta = porUrl.get(clave(u.href)), host = porHost.get(u.hostname) || 0;
    const previo = analisis.find(a => clave(a.url) === clave(u.href)), s = senales(u, crudo);
    if (host && !exacta) s.unshift(`Hay ${host} URL de este mismo sitio en la lista negra.`);
    if (previo?.veredicto === 'sospechosa') s.unshift('Algún motor del sandbox la marcó.');
    const mala = exacta || previo?.veredicto === 'maliciosa';
    // http por sí solo no basta para llamarla sospechosa
    const sosp = s.some(x => !x.startsWith('No usa cifrado'));
    const titulo = mala ? 'No la abras: es maliciosa' : sosp ? 'Sospechosa: no la abras todavía' : 'Sin coincidencias';
    const texto = exacta ? `Está en la lista negra como ${exacta.tipo} (${exacta.fuente}), vista el ${fecha(exacta.vista)}.` : mala ? 'El sandbox la marcó como maliciosa.'
      : sosp ? 'No está en la lista negra, pero tiene estas señales:' : 'No está en la lista negra ni muestra señales claras de engaño. Eso no garantiza que sea segura.';
    $('res').innerHTML = `<div class="${mala ? 'mala' : ''}"><h3>${titulo}</h3><code>${esc(desactiva(u.href))}</code><p>${esc(texto)}</p>${s.length ? `<ul>${s.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}<p class="nota">Esto es un chequeo <b>rápido y local</b> (lista negra + señales). Para el <b>veredicto real conectado</b>, analízala en el sandbox (urlscan).</p><div class="acc"><a href="#sandbox" id="a-sb" class="btn-pri">▶ Analizar de verdad en el sandbox (urlscan)</a><a href="https://urlscan.io/search/#${encodeURIComponent('page.domain:' + u.hostname)}" target="_blank" rel="noopener">Buscar el dominio en urlscan</a><a href="https://www.virustotal.com/gui/domain/${encodeURIComponent(u.hostname)}" target="_blank" rel="noopener">Ver el dominio en VirusTotal</a></div></div>`;
    $('a-sb').addEventListener('click', e => { e.preventDefault(); $('sb-url').value = u.href; location.hash = 'sandbox'; setTimeout(() => { const f = $('f-sb'); if (f) f.requestSubmit ? f.requestSubmit() : f.dispatchEvent(new Event('submit', { cancelable: true })); }, 200); });
  });
}

const RIESGO = Motor.RIESGO;
const esIp = h => /^(\d{1,3}\.){3}\d{1,3}$/.test(h) && h.split('.').every(n => +n < 256);
const interna = ip => /^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^(22[4-9]|2[3-5]\d)\./.test(ip);
const pide = async (u, o) => { const r = await fetch(u, { ...o, signal: AbortSignal.timeout(45000), referrerPolicy: 'no-referrer' }); return [r.status, await r.json().catch(() => ({}))]; };

const di = (id, t, x = '') => { $(id).innerHTML = `<div><h3>${esc(t)}</h3>${esc(x)}</div>`; };
const SIN_RED = 'No hubo respuesta. En la vista previa no funciona; en la página publicada, revisa tu conexión e inténtalo otra vez.';
const enlaceCve = c => `<a href="${nvd(c)}" target="_blank" rel="noopener">${esc(c)}</a>`;
// Botón para enviar una vulnerabilidad (día cero, crítica o aviso de fabricante) a la matriz/hallazgos, una por una.
const btnM = (t, s, o, a = '', cve = '', d = '') => `<button class="mini-add" title="Agregar esta vulnerabilidad a tu matriz y hallazgos" data-t="${esc(t)}" data-s="${esc(s)}" data-o="${esc(o)}" data-a="${esc(a)}" data-c="${esc(cve)}" data-d="${esc(d)}">+ Matriz</button>`;
document.addEventListener('click', e => {
  const b = e.target.closest('.mini-add'); if (!b || b.disabled) return;
  const d = b.dataset;
  const h = Motor.hallazgo(d.t, d.s, d.a, d.o, { desc: d.d, refs: d.c ? d.c.split(' ').filter(Boolean) : [] });
  const r = agrega([h]); b.textContent = r.n ? '✓ En la matriz' : 'Ya estaba'; b.disabled = true; b.classList.add('ok');
});
const shodan = ip => pide(`https://internetdb.shodan.io/${ip}`).then(([s, d]) => s === 200 ? { ...d, ip } : { ip, vacio: s === 404, fallo: s !== 404 }).catch(() => ({ ip, fallo: true }));
const dns = (n, t) => pide(`https://dns.google/resolve?type=${t}&name=${encodeURIComponent(n)}`).then(([s, d]) => { if (s !== 200) throw Error('dns'); return (d.Answer || []).map(a => a.data); });
const leeHost = v => { const c = reactiva(v), h = new URL(/^https?:\/\//i.test(c) ? c : 'http://' + c).hostname.replace(/\.$/, ''); if (!esIp(h) && !/^([a-z0-9_-]+\.)+[a-z0-9-]{2,}$/.test(h)) throw 0; return h; };

// Formulario de escaneo: exige autorización y descarta respuestas de un envío anterior
function escaner(f, campo, caja, lee, ejecuta) {
  let turno = 0;
  $(f).addEventListener('submit', async e => {
    e.preventDefault(); const mio = ++turno; let v;
    try { v = lee($(campo).value); } catch (x) { return di(caja, 'Revisa lo que escribiste', x instanceof Aviso ? x.message : `Escribe algo como ${$(campo).placeholder}.`); }
    if (!$(campo + '-ok').checked) return di(caja, 'Falta la autorización', 'Marca la casilla si es tuyo o tienes permiso para revisarlo.');
    di(caja, 'Escaneando…', 'Puede tardar hasta un minuto.');
    let r; try { r = await ejecuta(v); } catch (x) { if (mio === turno) di(caja, 'No se pudo completar', x instanceof Aviso ? x.message : SIN_RED); return; }
    if (mio === turno) { $(caja).innerHTML = r.html; ofrece(caja, r.hall); }
  });
}
class Aviso extends Error {}

// Indicador "Tu conexión": detecta si el navegador del usuario tiene IPv4 e IPv6.
let conxHecha = false;
async function tuConexion() {
  if (conxHecha || !$('web-conx')) return; conxHecha = true;
  $('web-conx').innerHTML = '<div><h3>Tu conexión a Internet</h3><p class="nota">Comprobando si navegas por IPv4 y/o IPv6…</p></div>';
  const ping = url => Promise.race([pide(url).then(([s, d]) => s === 200 ? (d.ip || true) : null).catch(() => null), new Promise(r => setTimeout(() => r(null), 6000))]);
  const [v4, v6] = await Promise.all([ping('https://api4.ipify.org?format=json'), ping('https://api6.ipify.org?format=json')]);
  const tiene = x => x && x !== true;
  const fila = (et, x) => `<li><span>${et}</span><span>${x ? `<b style="color:var(--marca)">Sí</b>${tiene(x) ? ` · ${esc(x)}` : ''}` : '<b>No disponible</b>'}</span></li>`;
  let msg;
  if (v4 && v6) msg = 'Tienes <b>IPv4 e IPv6</b>. Donde un sitio ofrezca IPv6 (registro AAAA), tu equipo puede navegarlo por IPv6.';
  else if (v4) msg = 'Navegas por <b>IPv4</b>. Tu conexión no tiene IPv6, así que aunque un sitio ofrezca IPv6, lo alcanzas por IPv4.';
  else if (v6) msg = 'Tienes <b>IPv6</b> pero no se detectó IPv4.';
  else msg = 'No se pudo determinar (tu red o un bloqueador pudo impedir la comprobación).';
  $('web-conx').innerHTML = `<div><h3>Tu conexión a Internet</h3><ul class="pares">${fila('IPv4', v4)}${fila('IPv6', v6)}</ul><p>${msg}</p><p class="nota">Nota honesta: el navegador no revela con exactitud por cuál protocolo se cargó una página de otro sitio. Lo que ves aquí es la conectividad de <b>tu</b> conexión; más abajo, al escanear un sitio, verás si <b>ese sitio</b> ofrece IPv4/IPv6 (A/AAAA).</p></div>`;
}
function escaneoWeb() {
  escaner('f-web', 'dominio', 'res-web', v => { const h = leeHost(v); if (esIp(h)) throw new Aviso('Escribe un nombre de dominio, no una IP.'); return h; }, async h => {
    const raiz = h.replace(/^www\./, '');
    const reg = (n, t) => dns(n, t).catch(() => null);
    const SEL = ['google', 'default', 'selector1', 'selector2', 's1', 's2', 'k1', 'dkim', 'mail', 'smtp', 'zoho', 'protonmail', 'zzq-noexiste-9173'];
    const [w, a, aaaa, cname, mx, ns, txt, dmarc, ...dkims] = await Promise.all([
      pide(`https://observatory-api.mdn.mozilla.net/api/v2/scan?host=${encodeURIComponent(h)}`, { method: 'POST' }).then(r => r[1]).catch(() => null),
      reg(h, 'A'), reg(h, 'AAAA'), reg(h, 'CNAME'), reg(raiz, 'MX'), reg(raiz, 'NS'),
      reg(raiz, 'TXT'), reg('_dmarc.' + raiz, 'TXT'),
      ...SEL.map(s => reg(`${s}._domainkey.${raiz}`, 'TXT'))]);
    if (!w && !a && !txt) throw Error('red');
    const limpio = l => (l || []).map(t => t.replace(/"\s+"/g, '').replace(/"/g, ''));
    const spf = limpio(txt).find(t => /^v=spf1/i.test(t)), dm = limpio(dmarc).find(t => /^v=DMARC1/i.test(t));
    // DKIM válido = v=DKIM1 con clave real (p= con material). El selector señuelo detecta comodines.
    const esDkim = reg => limpio(reg).some(t => /v=DKIM1/i.test(t) && /\bp=[A-Za-z0-9+/]{20,}/i.test(t));
    const comodin = esDkim(dkims[SEL.length - 1]);
    const selFound = comodin ? [] : SEL.slice(0, -1).filter((s, i) => esDkim(dkims[i]));
    const spfAll = spf && (spf.match(/([~\-?+])all/i) || [])[1], dmPol = dm && (dm.match(/p=(\w+)/i) || [])[1];
    const tieneIpv6 = (aaaa || []).length > 0, tieneMx = (mx || []).length > 0, usaCorreo = tieneMx || !!spf;
    const O = 'Escaneo web', hall = [];
    if (/^[C-F]/.test(w?.grade || '')) hall.push(Motor.hallazgo('Cabeceras y protecciones web insuficientes', /^[DF]/.test(w.grade) ? 'Media' : 'Baja', h, O, { desc: 'MDN HTTP Observatory probó las cabeceras de seguridad (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, cookies, Subresource Integrity, Referrer-Policy y más) y varias faltan o están mal configuradas.', evidencia: `Nota ${w.grade}, ${w.score} puntos. Falló ${w.tests_failed} de ${w.tests_quantity} pruebas. Medición de MDN del ${w.scanned_at ? new Date(w.scanned_at).toLocaleString('es') : '—'}.`, reco: 'Abre el informe de MDN para ver qué cabecera falta y cómo corregirla.', refs: [`https://developer.mozilla.org/en-US/observatory/analyze?host=${h}`] }));
    if (usaCorreo) {
      if (!spf) hall.push(Motor.hallazgo('El dominio no tiene SPF', 'Media', raiz, O, { desc: 'SPF indica qué servidores pueden enviar correo en nombre del dominio. Sin él es más fácil suplantarlo.', reco: 'Publica un SPF que termine en -all (rechaza) o ~all (marca como sospechoso).', refs: ['https://datatracker.ietf.org/doc/html/rfc7208'] }));
      else if (spfAll === '+') hall.push(Motor.hallazgo('El SPF permite a cualquiera enviar correo', 'Alta', raiz, O, { desc: 'El registro termina en +all: autoriza a todo el mundo a enviar correo como el dominio.', evidencia: spf, reco: 'Cámbialo a -all y deja solo los servidores legítimos.' }));
      if (!selFound.length && !comodin) hall.push(Motor.hallazgo('No se detectó DKIM', 'Baja', raiz, O, { desc: 'DKIM firma el correo saliente para probar que es auténtico. No se encontró con los selectores comunes; puede usar otro distinto.', reco: 'Confirma el selector con tu proveedor de correo y publica la clave DKIM.' }));
      if (!dm) hall.push(Motor.hallazgo('El dominio no tiene DMARC', 'Media', raiz, O, { desc: 'DMARC le dice al receptor qué hacer con el correo que falla SPF o DKIM. Sin él es más fácil suplantar el dominio.', evidencia: `Sin registro en _dmarc.${raiz}`, reco: 'Publica DMARC y avanza hasta p=quarantine o p=reject.', refs: ['https://datatracker.ietf.org/doc/html/rfc7489'] }));
      else if (/none/i.test(dmPol || '')) hall.push(Motor.hallazgo('DMARC solo vigila (p=none)', 'Media', raiz, O, { desc: 'Con p=none DMARC observa pero no bloquea el correo falso.', evidencia: dm, reco: 'Cuando el reporte esté limpio, pasa a p=quarantine y luego p=reject.' }));
    }
    const lista = arr => (arr && arr.length) ? arr.map(esc).join('<br>') : '—';
    const li = (k, v) => `<li><span>${k}</span><span>${v}</span></li>`;
    const grave = hall.some(x => x.sev === 'Alta' || x.sev === 'Crítica');
    return { hall, html: `<div${grave ? ' class="mala"' : ''}><h3>${grave ? 'Hay que corregir algo importante' : hall.length ? 'Hay cosas que mejorar' : 'Buena configuración'}</h3><code>${esc(h)}</code>
      <h4>Cómo resuelve el dominio</h4><ul class="pares">
        ${li('IPv4 (A)', lista(a))}
        ${li('IPv6 (AAAA)', tieneIpv6 ? lista(aaaa) : 'No tiene. Solo resuelve por IPv4.')}
        ${cname && cname.length ? li('CNAME', lista(cname)) : ''}
        ${li('Servidores de nombres (NS)', lista(ns))}
        ${li('Correo entrante (MX)', tieneMx ? lista(mx) : 'No recibe correo (sin MX)')}</ul>
      <h4>Seguridad del sitio</h4>${w?.grade ? `Nota <b>${esc(w.grade)}</b> (${esc(w.score)} puntos). Falló ${esc(w.tests_failed)} de ${esc(w.tests_quantity)} pruebas. <span class="nota">Lo mide MDN HTTP Observatory; el detalle por cabecera está en su informe.</span>` : 'No se pudo calificar el sitio ahora.'}
      <h4>Correo de ${esc(raiz)}</h4>${usaCorreo ? `<ul>
        <li>SPF: ${spf ? `configurado${spfAll ? ` (${esc(spfAll)}all)` : ''}.` : 'falta.'}</li>
        <li>DKIM: ${comodin ? 'el dominio responde a cualquier selector (comodín); no se puede confirmar.' : selFound.length ? `detectado (selector ${esc(selFound.join(', '))}).` : 'no detectado con los selectores comunes.'}</li>
        <li>DMARC: ${dm ? `política p=${esc(dmPol || '?')}.` : 'falta.'}</li></ul>` : '<p>El dominio no parece usar correo (sin MX ni SPF).</p>'}
      <p class="nota">El certificado TLS no se puede leer desde el navegador; compruébalo en SSL Labs.</p>
      <div class="acc"><a href="https://developer.mozilla.org/en-US/observatory/analyze?host=${encodeURIComponent(h)}" target="_blank" rel="noopener">Ver cabeceras en MDN</a><a href="https://www.ssllabs.com/ssltest/analyze.html?d=${encodeURIComponent(h)}&hideResults=on" target="_blank" rel="noopener">Probar el certificado en SSL Labs</a><a href="https://crt.sh/?q=${encodeURIComponent('%.' + h)}" target="_blank" rel="noopener">Ver subdominios en los certificados (crt.sh)</a><a href="https://dnsdumpster.com/" target="_blank" rel="noopener">Mapa del dominio (DNSDumpster)</a></div></div>` };
  });
}

function informe(hosts, kev) {
  const cves = [...new Set(hosts.flatMap(x => x.vulns || []))], activas = cves.filter(c => kev.has(c));
  const expuestos = [...new Set(hosts.flatMap(x => x.ports || []))].filter(p => RIESGO[p]);
  const titulo = activas.length ? 'Posibles fallas bajo ataque: revísalas hoy' : cves.length || expuestos.length ? 'Hay cosas que revisar' : hosts.some(x => x.fallo) ? 'Escaneo incompleto' : hosts.every(x => x.vacio) ? 'Shodan no tiene datos de estas IP' : 'Sin problemas conocidos';
  return `<div class="${activas.length ? 'peligro' : ''}"><h3>${titulo}</h3>${activas.length ? `<p>En la lista de ataques confirmados: ${activas.map(enlaceCve).join(', ')}.</p>` : ''}
    <table class="stack"><thead><tr><th scope="col">IP</th><th scope="col">Puertos vistos</th><th scope="col">Posibles fallas</th></tr></thead><tbody>${hosts.filter(x => !x.vacio || hosts.length <= 4).map(x => `<tr><td data-l="IP"><div>${esc(x.ip)}</div></td><td data-l="Puertos"><div>${x.fallo ? 'No respondió' : x.vacio ? 'Sin datos' : esc((x.ports || []).join(', ') || 'Ninguno')}</div></td><td data-l="Fallas"><div>${(x.vulns || []).length || (x.fallo || x.vacio ? '' : 'Ninguna')}</div></td></tr>`).join('')}</tbody></table>
    ${hosts.length > 4 ? `<p>${hosts.length} IP revisadas, ${hosts.filter(x => x.vacio).length} sin datos.</p>` : ''}
    ${expuestos.length ? `<h4>Puertos que conviene cerrar o proteger</h4><ul>${expuestos.map(p => `<li>${esc(p)}: ${RIESGO[p]}</li>`).join('')}</ul>` : ''}
    ${cves.length ? `<h4>Lista de posibles fallas (${cves.length})</h4>${cves.slice(0, 40).map(enlaceCve).join(', ')}${cves.length > 40 ? ' y más' : ''}. Shodan las deduce por la versión del programa: confírmalas antes de actuar.` : ''}</div>`;
}

const hallHosts = (hosts, kev) => hosts.flatMap(x => [...(x.ports || []).filter(p => RIESGO[p]).map(p => Motor.puertoExpuesto(x.ip, p, 'Shodan', `Puerto ${p} visto por Shodan`)),
  ...((x.vulns || []).length ? [Motor.hallazgo('Posibles fallas conocidas en servicios publicados', x.vulns.some(c => kev.has(c)) ? 'Crítica' : 'Media', x.ip, 'Shodan', { desc: 'Shodan las deduce por la versión del programa. Hay que confirmarlas.' + (x.vulns.some(c => kev.has(c)) ? ' Alguna está en la lista de ataques confirmados de CISA.' : ''), evidencia: x.vulns.join(', '), reco: 'Actualiza los programas afectados.', refs: x.vulns })] : [])]);
const hallNmap = (x, kev) => x.hosts.flatMap(h => h.puertos.flatMap(p => [...(RIESGO[p.n] ? [Motor.puertoExpuesto(h.ip, p.n, 'Nmap', `${p.n}/tcp ${p.programa || p.servicio}`)] : []),
  ...(p.cves.size ? [Motor.hallazgo(`Programa con fallas conocidas: ${p.programa || p.servicio}`, [...p.cves.keys()].some(c => kev.has(c)) ? 'Crítica' : Motor.porCvss(Math.max(...p.cves.values())), `${h.ip}:${p.n}`, 'Nmap', { desc: 'Se deducen por la versión detectada. Hay que confirmarlas.' + ([...p.cves.keys()].some(c => kev.has(c)) ? ' Alguna está en la lista de ataques confirmados de CISA.' : ''), evidencia: `${p.programa} en ${p.n}/tcp. CVSS máximo: ${Math.max(...p.cves.values())}`, reco: 'Actualiza a una versión con soporte.', refs: [...p.cves].sort((a, b) => kev.has(b[0]) - kev.has(a[0]) || b[1] - a[1]).map(c => c[0]) })] : []),
  ...hallazgosWeb(p).map(([t, s]) => Motor.hallazgo(t, /\.git|configuración/.test(t) ? 'Alta' : /Rutas/.test(t) ? 'Baja' : 'Media', `${h.ip}:${p.n}`, 'Nmap', { evidencia: s, reco: 'Corrige la configuración del servidor web y repite la prueba.' })),
  ...(!RIESGO[p.n] && !p.cves.size && !hallazgosWeb(p).length ? [Motor.hallazgo(`Servicio detectado: ${p.programa || p.servicio || 'desconocido'}`, 'Informativa', `${h.ip}:${p.n}`, 'Nmap', { desc: 'Puerto abierto con un servicio identificado. No es una falla por sí mismo; sirve para inventario y para buscar fallas conocidas de ese programa y versión en el Correlador.', evidencia: `${p.n}/tcp ${p.servicio || ''}${p.programa ? ' — ' + p.programa : ''}`.trim(), reco: p.programa ? 'Lleva el programa y la versión al Correlador de fallas para ver CVE conocidos; cierra el puerto si no hace falta exponerlo.' : 'Confirma qué servicio es y si debe estar expuesto.' })] : [])]));

const aNum = ip => ip.split('.').reduce((n, x) => n * 256 + +x, 0), aIp = n => [24, 16, 8, 0].map(b => Math.floor(n / 2 ** b) % 256).join('.');
function leeRango(v) {
  const m = v.trim().match(/^([\d.]+)(?:\/(\d{1,2})|\s*-\s*([\d.]+))?$/);
  if (!m || !esIp(m[1])) throw 0;
  let a = aNum(m[1]), b = a;
  if (m[2]) { const t = 2 ** (32 - m[2]); if (m[2] > 32) throw 0; a = Math.floor(a / t) * t; b = a + t - 1; }
  else if (m[3]) { b = m[3].includes('.') ? (esIp(m[3]) ? aNum(m[3]) : NaN) : Math.floor(a / 256) * 256 + +m[3]; }
  if (!(b >= a)) throw 0;
  if (b - a > 31) throw new Aviso('El rango tiene más de 32 IP. Usa /27 o uno más pequeño.');
  const ips = Array.from({ length: b - a + 1 }, (_, i) => aIp(a + i));
  if (ips.some(interna)) throw new Aviso('Ese rango es de una red interna. Usa la sección «Mi red local».');
  return ips;
}

function escaneos(explotadas) {
  const kev = new Set(explotadas.map(f => f.id));
  escaneoWeb();
  escaner('f-host', 'host', 'res-host', v => { const h = leeHost(v); if (esIp(h) && interna(h)) throw new Aviso('Esa IP es de una red interna. Usa la sección «Mi red local».'); return h; }, async h => {
    const ips = esIp(h) ? [h] : (await dns(h, 'A')).filter(i => esIp(i) && !interna(i)).slice(0, 4);
    if (!ips.length) throw new Aviso('Ese dominio no tiene una IP pública (IPv4). Revisa que esté bien escrito.');
    const r = await Promise.all(ips.map(shodan)); if (r.every(x => x.fallo)) throw Error('red');
    return { hall: hallHosts(r, kev), html: informe(r, kev) + (esIp(h) ? '' : '<div>Si el sitio usa Cloudflare u otro CDN, estos datos son de ese servicio y no de tu servidor.</div>') };
  });
  escaner('f-red', 'rango', 'res-red', leeRango, async ips => {
    const r = []; for (let i = 0; i < ips.length; i += 8) r.push(...await Promise.all(ips.slice(i, i + 8).map(shodan)));
    if (r.every(x => x.fallo)) throw Error('red');
    return { hall: hallHosts(r, kev), html: informe(r, kev) };
  });
}

// ---------- Sandbox: lanza el flujo de GitHub; las claves de urlscan y VirusTotal nunca llegan al navegador ----------
const guarda = { lee: k => { try { return localStorage.getItem(k) || ''; } catch { return ''; } }, pon: (k, v) => { try { v ? localStorage.setItem(k, v) : localStorage.removeItem(k); return true; } catch { return false; } } };
const N = { maliciosa: 'Maliciosa', sospechosa: 'Sospechosa', sin_deteccion: 'Sin detección' };
const enlaceInforme = (r, t) => r && /^https:\/\/(urlscan\.io|www\.virustotal\.com)\//.test(r.informe) ? `<a href="${esc(r.informe)}" target="_blank" rel="noopener">${t}</a> ` : '';
function sandbox(p, analisis) {
  const api = `https://api.github.com/repos/${p.repo}`, flujo = 'analizar-url.yml', hayRepo = repoOk(p.repo);
  const historial = () => { if (!analisis.length) return; $('analisis').innerHTML = '<h2>Últimos análisis</h2><div></div>';
    tabla($('analisis').lastChild, [['URL', a => esc(desactiva(a.url))], ['Veredicto', a => `<span class="et ${a.veredicto === 'maliciosa' ? 'r' : ''}">${N[a.veredicto] || ''}</span>`], ['Fecha', a => esc(momento(a.fecha))], ['Informe', a => enlaceInforme(a.urlscan, 'urlscan') + enlaceInforme(a.virustotal, 'VirusTotal')]], analisis, '', 10); };
  const estado = () => { const t = guarda.lee('gh-token');
    $('sb-estado').innerHTML = `<p class="est ${p.sandbox ? 'si' : ''}">${p.sandbox ? 'Clave del sandbox: guardada' : 'Clave del sandbox: falta. Guarda VT_API_KEY o URLSCAN_API_KEY en los Secrets de tu repositorio. Si acabas de hacerlo, ya puedes analizar.'}</p><p class="est ${t ? 'si' : ''}">${t ? 'GitHub: conectado en este navegador' : 'GitHub: sin conectar. Hazlo abajo, en «Conexión con GitHub».'}</p>`;
    $('olvidar').hidden = !t; if (!t) $('sb-con').open = true; };
  $('f-token').addEventListener('submit', e => { e.preventDefault(); const v = $('token').value.trim();
    if (!/^(github_pat_|ghp_)\w{20,}$/.test(v)) return di('res-sb', 'Ese código no parece correcto', 'Debe empezar por github_pat_.');
    if (!guarda.pon('gh-token', v)) return di('res-sb', 'Tu navegador no dejó guardar el código'); $('token').value = ''; $('sb-con').open = false; $('res-sb').innerHTML = ''; estado(); });
  $('olvidar').addEventListener('click', () => { guarda.pon('gh-token', ''); estado(); });
  const espera = ms => new Promise(r => setTimeout(r, ms));
  let ocupado = false;
  $('f-sb').addEventListener('submit', async e => {
    e.preventDefault(); if (ocupado) return; let u; const c = reactiva($('sb-url').value);
    try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(c) ? c : 'http://' + c); if (!/^https?:$/.test(u.protocol) || !/\./.test(u.hostname)) throw 0; } catch { return di('res-sb', 'Eso no parece una URL', 'Escribe algo como https://ejemplo.com/acceso.'); }
    if (!hayRepo) return di('res-sb', 'Solo funciona en la página publicada', 'Esta es una vista previa.');
    const t = guarda.lee('gh-token'); if (!t) { $('sb-con').open = true; return di('res-sb', 'Falta conectar GitHub', 'Sigue los pasos de «Conexión con GitHub», aquí abajo.'); }
    const cab = { Authorization: `Bearer ${t}`, Accept: 'application/vnd.github+json' }, inicio = Date.now() - 60000;
    ocupado = true; di('res-sb', 'Enviando al sandbox…');
    try {
      const [s] = await pide(`${api}/actions/workflows/${flujo}/dispatches`, { method: 'POST', headers: { ...cab, 'Content-Type': 'application/json' }, body: JSON.stringify({ ref: 'main', inputs: { url: u.href, visibilidad: 'unlisted' } }) });
      if (s === 401) throw new Aviso('GitHub no reconoce el código. Puede haber caducado: crea otro.');
      if (s === 403 || s === 404) throw new Aviso('El código no tiene permiso para este repositorio. Revisa los pasos 2 y 3.');
      if (s >= 300) throw new Aviso('GitHub rechazó el análisis. Inténtalo en unos minutos.');
      di('res-sb', 'Analizando…', 'Tarda de 1 a 5 minutos. Deja esta página abierta.');
      for (let i = 0; i < 40; i++) {
        await espera(15000);
        const [, r] = await pide(`${api}/contents/portal/data/analisis.json?ref=main&t=${Date.now()}`, { headers: { ...cab, Accept: 'application/vnd.github.raw+json' } }).catch(() => [0, null]);
        const a = Array.isArray(r) && r.find(x => clave(x.url) === clave(u.href) && Date.parse(x.fecha) >= inicio);
        if (a) { analisis.splice(0, analisis.length, ...r); historial(); const us = a.urlscan, vt = a.virustotal;
          $('res-sb').innerHTML = `<div class="${a.veredicto === 'maliciosa' ? 'mala' : ''}"><h3>${N[a.veredicto] || 'Terminado'}</h3><code>${esc(desactiva(a.url))}</code><ul>${us ? `<li>urlscan: ${us.malicioso ? 'maliciosa' : 'sin detección'}. ${us.titulo ? `Título: «${esc(us.titulo)}». ` : ''}${us.ip ? `IP ${esc(us.ip)} ${esc(us.pais)}.` : ''}</li>` : ''}${vt ? `<li>VirusTotal: ${esc(vt.malicioso)} de ${esc(vt.motores)} motores la marcan.</li>` : ''}</ul><div class="acc">${enlaceInforme(us, 'Informe de urlscan')}${enlaceInforme(vt, 'Informe de VirusTotal')}</div></div>`; return; }
        const [, w] = await pide(`${api}/actions/workflows/${flujo}/runs?event=workflow_dispatch&per_page=1`, { headers: cab }).catch(() => [0, null]);
        const run = w?.workflow_runs?.[0];
        if (run && Date.parse(run.created_at) >= inicio && run.conclusion && run.conclusion !== 'success') throw new Aviso(p.sandbox ? 'El sandbox no pudo analizar esa URL. A veces rechaza sitios caídos o bloqueados.' : 'Revisa que VT_API_KEY o URLSCAN_API_KEY esté bien guardada en los Secrets del repositorio.');
      }
      throw new Aviso('Tardó más de lo normal. El resultado aparecerá aquí cuando termine: recarga más tarde.');
    } catch (x) { di('res-sb', 'No se pudo completar', x instanceof Aviso ? x.message : SIN_RED); } finally { ocupado = false; }
  });
  estado(); historial();
}

function alertas(p, fab) {
  const pinta = () => { const t = guarda.lee('tecnologias').split(',').map(x => sinAcento(x.trim())).filter(x => x.length > 1);
    if (!t.length) { $('res-tec').innerHTML = ''; $('c-ale').innerHTML = '<p>Dinos qué tecnologías usas y verás solo las fallas que les afectan.</p>'; return; }
    const da = s => t.some(x => sinAcento(s).includes(x));
    const filas = [...p.explotadas.filter(f => hace(f.alta) < 90 && da(`${f.marca} ${f.producto}`)).map(f => ({ id: f.id, que: `${f.marca} ${f.producto}`, txt: f.resumen, dia: f.alta, at: 1 })),
      ...p.criticas.filter(f => da(f.resumen)).map(f => ({ id: f.id, que: 'Crítica nueva', txt: f.resumen, dia: f.publicada })),
      ...fab.filter(f => hace(f.fecha) < 7 && da(`${f.marca} ${f.titulo}`)).map(f => ({ id: f.cves[0], que: f.titulo, txt: f.resumen, dia: f.fecha, at: f.ataque, fab: f.marca, url: f.enlace }))].sort((a, b) => b.dia.localeCompare(a.dia));
    $('res-tec').innerHTML = `<h2 style="margin-top:28px">${filas.length === 1 ? '1 alerta' : filas.length + ' alertas'} para tus tecnologías</h2><p>Ataques confirmados en 90 días; críticas y avisos de fabricantes de 7 días.</p><div></div>`;
    $('c-ale').innerHTML = `<strong class="num">${filas.length.toLocaleString('es')}</strong><span>para tus tecnologías</span>${mini(filas.slice(0, 4), f => `<span>${esc(f.que.slice(0, 70))}</span><span>${fecha(f.dia)}</span>`)}`;
    tabla($('res-tec').lastChild, [['Falla', f => `<b>${esc(f.que)}</b><br>${esc(f.txt)}`], ['Estado', f => `<span class="et ${f.at ? 'r' : ''}">${f.at ? 'Bajo ataque' : f.fab ? 'Aviso de ' + esc(f.fab) : 'Crítica'}</span>`], ['Ficha', f => f.url ? `<a href="${esc(f.url)}" target="_blank" rel="noopener">Ver aviso</a>` : `<span class="fijo">${enlaceCve(f.id)}</span>`], ['Fecha', f => `<span class="fijo">${fecha(f.dia)}</span>`],
      ['Matriz', f => btnM(f.que, f.at ? 'Crítica' : 'Alta', f.fab ? 'Aviso de ' + f.fab : 'Mis alertas', f.fab || '', f.id || '', `${f.txt || ''}${f.at ? ' Bajo ataque confirmado.' : ''}`)]], filas, 'Ninguna falla reciente para esas tecnologías.'); };
  $('tec').value = guarda.lee('tecnologias');
  $('f-tec').addEventListener('submit', e => { e.preventDefault(); if (!guarda.pon('tecnologias', $('tec').value.trim())) $('res-tec').innerHTML = '<p>Tu navegador no dejó guardar la lista.</p>'; else pinta(); });
  $('aviso-correo').innerHTML = 'Además, cada ataque nuevo que confirme CISA abre un aviso en GitHub, con cualquier tecnología. ' + (repoOk(p.repo) ? `<a href="https://github.com/${esc(p.repo)}/issues" target="_blank" rel="noopener">Ver avisos</a>` : '');
  pinta();
}

const mini = (l, f) => `<ul class="mini">${l.map(x => `<li>${f(x)}</li>`).join('')}</ul>`;
function cajitas(p, lista, analisis, fab) {
  const k = p.explotadas, n = d => k.filter(f => hace(f.alta) < d).length;
  $('c-kev').innerHTML = `<p class="kev-cab"><strong class="num chico peligro">${n(7)}</strong> <span>vulnerabilidades <b>bajo ataque confirmado</b> en 7 días · ${n(30)} en 30. Fuente: catálogo KEV de CISA.</span></p>${mini(k.slice(0, 5), f => `<span><b>${esc(f.marca)} ${esc(f.producto)}</b><br>${enlaceCve(f.id)}</span><span>${fecha(f.alta)}</span>`)}`;
  const sem = fab.filter(f => hace(f.fecha) < 7), por = {}; sem.forEach(f => { por[f.marca] = (por[f.marca] || 0) + 1; });
  $('c-fab').innerHTML = `<strong class="num">${sem.length.toLocaleString('es')}</strong><span>avisos en 7 días</span>${mini(Object.entries(por).sort((a, b) => b[1] - a[1]).slice(0, 5), ([m, c]) => `<span>${esc(m)}</span><span>${c}</span>`)}`;
  $('c-crit').innerHTML = `<strong class="num">${p.criticas.length}</strong><span>CVE críticos en 7 días</span>${mini(p.criticas.slice(0, 4), f => `${enlaceCve(f.id)}<span>CVSS ${esc(f.cvss ?? '–')}</span>`)}`;
  $('c-lis').innerHTML = `<strong class="num">${lista.length.toLocaleString('es')}</strong><span>URL peligrosas</span>${mini(lista.slice(0, 3), f => `<span>${esc(desactiva(f.url).slice(0, 60))}</span>`)}`;
  $('c-san').innerHTML = `<div class="est ${p.sandbox ? 'si' : ''}">${p.sandbox ? 'Listo para analizar' : 'Falta una clave gratuita'}</div>${analisis.length ? mini(analisis.slice(0, 3), a => `<span>${esc(desactiva(a.url).slice(0, 50))}</span><span>${N[a.veredicto] || ''}</span>`) : '<p style="margin-top:12px">Todavía no hay análisis.</p>'}`;
  const T = { local: ['pu-obj', '192.168.1.0/24 o una IP'], web: ['dominio', 'misitio.com'], equipo: ['host', 'misitio.com o 203.0.113.10'], red: ['rango', '203.0.113.0/28'] };
  $('c-tipo').addEventListener('input', () => { $('c-obj').placeholder = T[$('c-tipo').value][1]; });
  $('c-esc').addEventListener('submit', e => { e.preventDefault(); const t = $('c-tipo').value, v = $('c-obj').value.trim();
    if (t === 'local') { if (window.panelInterno) window.panelInterno(v); else location.hash = 'local'; return; }
    const el = $(T[t][0]); if (!el) { location.hash = t; return; } el.value = v; location.hash = t; el.dispatchEvent(new Event('input')); });
  $('c-url').addEventListener('submit', e => { e.preventDefault(); $('url').value = $('c-u').value; location.hash = 'probar-url'; $('f-url').requestSubmit(); });
  $('c-sb').addEventListener('click', () => { $('sb-url').value = $('c-u').value; location.hash = 'sandbox'; });
}

function avisosFabricantes(p, fab) {
  const kev = new Set(p.explotadas.map(f => f.id)); fab.forEach(f => { f.ataque = f.cves.some(c => kev.has(c)); f.busca = sinAcento(`${f.marca} ${f.titulo} ${f.resumen} ${f.cves.join(' ')}`); });
  $('m-f').insertAdjacentHTML('beforeend', [...new Set(fab.map(f => f.marca))].sort().map(m => `<option>${esc(m)}</option>`).join(''));
  const pinta = () => { const q = sinAcento($('q-f').value.trim()), m = $('m-f').value, n = $('n-f').value, a = $('a-f').checked;
    tabla($('t-fab'), [['Aviso', f => `<a href="${esc(f.enlace)}" target="_blank" rel="noopener"><b>${esc(f.titulo)}</b></a>${f.resumen ? `<br>${esc(f.resumen)}` : ''}${f.ataque ? '<br><span class="et r">Bajo ataque</span>' : ''}`], ['Fabricante', f => `<span class="fijo">${esc(f.marca)}</span>`], ['Gravedad', f => esc(f.nivel || 'Sin dato')], ['Fecha', f => `<span class="fijo">${fecha(f.fecha)}</span>`],
      ['Matriz', f => btnM(f.titulo, f.ataque ? 'Crítica' : (f.nivel && Motor.SEV.includes(f.nivel) ? f.nivel : 'Alta'), `Aviso de ${f.marca}`, f.marca, [...(f.cves || []), f.enlace].filter(Boolean).join(' '), `${f.resumen || ''}${f.ataque ? ' Bajo ataque confirmado.' : ''}`)]],
      fab.filter(f => (!m || f.marca === m) && (!n || f.nivel === n) && (!a || f.ataque) && (!q || f.busca.includes(q))), 'Nada coincide con ese filtro.'); };
  ['q-f', 'm-f', 'n-f', 'a-f'].forEach(i => $(i).addEventListener('input', pinta)); pinta();
}

// ---------- Red local: habla con el programa que corre en el equipo de la persona ----------
// Lee el XML de Nmap; todo su texto viene de la red escaneada, así que siempre se escapa al mostrarlo
function leeNmap(xml, kev) {
  const d = new DOMParser().parseFromString(xml, 'application/xml'); if (d.querySelector('parsererror') || !d.querySelector('nmaprun')) throw Error('xml');
  const hosts = [...d.querySelectorAll('host')].filter(h => h.querySelector('status')?.getAttribute('state') !== 'down').map(h => {
    const a = (s, n) => h.querySelector(s)?.getAttribute(n) || '';
    const puertos = [...h.querySelectorAll('port')].filter(p => p.querySelector('state')?.getAttribute('state') === 'open').map(p => {
      const s = p.querySelector('service'), g = n => s?.getAttribute(n) || '', guion = {};
      p.querySelectorAll('script').forEach(x => { guion[x.getAttribute('id')] = x; });
      const cves = new Map();
      guion.vulners?.querySelectorAll('elem[key=id]').forEach(e => { if (/^CVE-\d{4}-\d+$/.test(e.textContent)) cves.set(e.textContent, parseFloat(e.parentNode.querySelector('elem[key=cvss]')?.textContent) || 0); });
      return { n: +p.getAttribute('portid'), servicio: g('name'), programa: [g('product'), g('version')].filter(Boolean).join(' '), guion, cves };
    });
    const hs = {}; h.querySelectorAll('hostscript > script').forEach(x => { hs[x.getAttribute('id')] = x.getAttribute('output') || ''; });
    const campo = (txt, re) => { const m = (txt || '').match(re); return m ? m[1].trim() : ''; };
    const smb = hs['smb-os-discovery'] || '';
    const so = campo(smb, /OS:\s*([^\n(]+)/i);
    const dominio = campo(smb, /Domain name:\s*([^\n]+)/i) || campo(smb, /Workgroup:\s*([^\n]+)/i);
    const nombreNet = campo(smb, /Computer name:\s*([^\n]+)/i) || campo(hs['nbstat'] || '', /NetBIOS name:\s*([^,\n]+)/i);
    return { ip: a('address[addrtype=ipv4]', 'addr') || a('address', 'addr'), mac: a('address[addrtype=mac]', 'vendor'), nombre: a('hostname', 'name'), nombreNet, so, dominio, puertos };
  });
  const cves = new Map(); hosts.forEach(h => h.puertos.forEach(p => p.cves.forEach((v, c) => cves.set(c, v))));
  const r = d.querySelector('nmaprun');
  return { hosts, cves: [...cves].sort((a, b) => kev.has(b[0]) - kev.has(a[0]) || b[1] - a[1]), activas: [...cves.keys()].filter(c => kev.has(c)), fecha: +r.getAttribute('start') * 1000, args: r.getAttribute('args') || '' };
}
function hallazgosWeb(p) {
  const L = [], o = n => p.guion[n]?.getAttribute('output')?.trim(), add = (t, x) => L.push([t, x]);
  if (o('http-git')) add('El código del sitio (.git) está expuesto', o('http-git'));
  if (o('http-config-backup')) add('Hay copias de archivos de configuración a la vista', o('http-config-backup'));
  if (o('http-cookie-flags')) add('Hay cookies sin protección', o('http-cookie-flags'));
  if (/Potentially risky methods/i.test(o('http-methods') || '')) add('Acepta métodos HTTP que conviene desactivar', o('http-methods'));
  if (o('http-enum')) add('Rutas interesantes que cualquiera puede ver', o('http-enum'));
  const c = o('ssl-enum-ciphers'); if (c && (/least strength: [B-F]/.test(c) || /TLSv1\.[01]\b|SSLv/.test(c))) add('El cifrado admite opciones débiles o antiguas', c);
  const fin = p.guion['ssl-cert']?.querySelector('elem[key=notAfter]')?.textContent; if (fin && Date.parse(fin) < Date.now()) add('El certificado está vencido', fin);
  return L;
}
function informeLocal(x) {
  const riesgo = [...new Set(x.hosts.flatMap(h => h.puertos.filter(p => RIESGO[p.n]).map(p => `${h.ip}, puerto ${p.n}: ${RIESGO[p.n]}`)))], web = x.hosts.flatMap(h => h.puertos.flatMap(p => hallazgosWeb(p).map(z => [`${h.ip}:${p.n}`, ...z])));
  const vivos = x.hosts.filter(h => h.puertos.length);
  const titulo = x.activas.length ? 'Posibles fallas bajo ataque: revísalas hoy' : x.cves.length || riesgo.length || web.length ? 'Hay cosas que revisar' : vivos.length ? 'No se vieron fallas en los servicios expuestos (eso no garantiza que el equipo sea seguro)' : x.hosts.length ? 'No se vieron puertos abiertos' : 'No respondió ningún equipo';
  const CVES = 40;
  return `<div><h3>${titulo}</h3><p>${x.hosts.length} ${x.hosts.length === 1 ? 'equipo respondió' : 'equipos respondieron'}, ${x.cves.length} posibles fallas. ${esc(momento(x.fecha))}.</p>
    ${x.activas.length ? `<p><span class="et r">Bajo ataque</span> ${x.activas.map(enlaceCve).join(', ')}</p>` : ''}
    ${vivos.length ? `<table class="stack"><thead><tr><th scope="col">Equipo</th><th scope="col">Puertos y programas</th><th scope="col">Fallas</th></tr></thead><tbody>${vivos.map(h => `<tr><td data-l="Equipo"><div><b>${esc(h.ip)}</b>${h.nombreNet ? `<br>${esc(h.nombreNet)}` : h.nombre ? `<br>${esc(h.nombre)}` : ''}${h.so ? `<br><span class="men">${esc(h.so)}</span>` : ''}${h.dominio ? `<br><span class="men">Dominio: ${esc(h.dominio)}</span>` : ''}${h.mac ? `<br><span class="men">${esc(h.mac)}</span>` : ''}</div></td><td data-l="Puertos"><div>${h.puertos.map(p => `${p.n} ${esc(p.programa || p.servicio)}`).join('<br>')}</div></td><td data-l="Fallas"><div>${new Set(h.puertos.flatMap(p => [...p.cves.keys()])).size || 'Ninguna'}</div></td></tr>`).join('')}</tbody></table><p class="nota">El nombre, el sistema y el dominio salen de lo que responde cada equipo (NetBIOS/SMB); si un dato no aparece es porque el equipo no lo entregó, no se inventa. Las «fallas» son <b>probables por la versión detectada</b>; se confirman revisando el equipo. Las marcadas «bajo ataque» están en el catálogo KEV de CISA.</p>` : ''}
    ${web.map(([d, t, s]) => `<div class="hall"><b>${esc(t)}</b> (${esc(d)})<details><summary>Ver detalle</summary><pre class="sal">${esc(s.slice(0, 4000))}</pre></details></div>`).join('')}
    ${riesgo.length ? `<h4>Servicios que conviene cerrar o proteger</h4><ul>${riesgo.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
    ${x.cves.length ? `<h4>Posibles fallas, las más graves primero</h4>${x.cves.slice(0, CVES).map(([c, v]) => `${enlaceCve(c)} (${v || 'sin nota'})`).join(', ')}${x.cves.length > CVES ? ` y ${x.cves.length - CVES} más` : ''}.<p style="margin:12px 0 0">Se deducen por la versión del programa: confírmalas antes de actuar.</p>` : ''}</div>`;
}
function informeIpScan(x) {
  const vivos = x.hosts;
  if (!vivos.length) return `<div><h3>No respondió ningún equipo</h3><p>Nadie contestó en ese rango. Puede que estén apagados, que un firewall bloquee el descubrimiento, o que no estés en la misma red. Prueba con la IP de un equipo que sepas encendido.</p></div>`;
  return `<div><h3>${vivos.length} ${vivos.length === 1 ? 'equipo encontrado' : 'equipos encontrados'}</h3>
    <p>Descubrimiento de equipos (IP Scan): quién está en la red. <b>No busca fallas.</b> Para analizar uno, pulsa «Ver vulnerabilidades» o escribe su IP arriba y usa Nmap o Fingerprint.</p>
    <table class="stack"><thead><tr><th scope="col">IP</th><th scope="col">Nombre</th><th scope="col">Fabricante (MAC)</th><th scope="col"></th></tr></thead><tbody>
    ${vivos.map(h => `<tr><td data-l="IP"><b>${esc(h.ip)}</b></td><td data-l="Nombre">${esc(h.nombreNet || h.nombre || '—')}</td><td data-l="Fabricante">${esc(h.mac || '—')}</td><td><button type="button" class="sec piv" data-ip="${esc(h.ip)}">Ver vulnerabilidades →</button></td></tr>`).join('')}</tbody></table>
    <p class="nota">El nombre y el fabricante (MAC) solo aparecen si el equipo los entrega y estás en la misma red; si falta un dato, no se inventa.</p></div>`;
}
const enlazado = location.hash.match(/^#local=([a-f0-9]{32})$/);
if (enlazado) { guarda.pon('escaner', enlazado[1]); history.replaceState(null, '', '#local'); }
function redLocal(explotadas) {
  const kev = new Set(explotadas.map(f => f.id)), base = 'http://localhost:8765';
  const pideLocal = async (r, o = {}) => { const x = await fetch(base + r, { ...o, headers: { 'X-Codigo': guarda.lee('escaner'), ...(o.body ? { 'Content-Type': 'application/json' } : {}) }, cache: 'no-store', referrerPolicy: 'no-referrer' }); if (x.ok) return x; const e = await x.json().catch(() => ({})); throw new Aviso(x.status === 401 ? 'Este navegador no está enlazado. Cierra el escáner y ábrelo otra vez.' : x.status === 403 ? 'Ese objetivo no está autorizado. Cierra el escáner, ábrelo otra vez y agrégalo allí.' : e.error || 'El escáner no aceptó la orden.'); };
  let reloj = 0, corriendo = false, tipoActual = 'completo', nivelActual = 'suave';
  const NOMBRE = { ipscan: 'IP Scan', nmap: 'Nmap', fingerprint: 'Fingerprint', vuln: 'Vulnerabilidades', completo: 'Escaneo completo', web: 'Web' };
  const avisoNivel = n => n === 'pasivo' ? 'Nivel pasivo: solo se descubren equipos; no se miran puertos ni fallas.' : n === 'completo' ? 'Nivel completo: se revisó todo. Un firewall pudo detectarlo; si falta algo, pudo bloquearlo.' : 'Nivel suave: pocos puertos y ritmo lento. Un escaneo de red solo ve servicios expuestos, así que ausencia de hallazgos no significa que el equipo sea seguro.';
  const pivotes = () => $('res-lo').querySelectorAll('button.piv').forEach(b => b.addEventListener('click', () => { $('lo-obj').value = b.dataset.ip; nivelActual = document.querySelector('input[name=lo-nivel]:checked')?.value || 'suave'; run('vuln'); $('f-lo').scrollIntoView({ behavior: 'smooth', block: 'start' }); }));
  const muestra = async () => {
    try {
      const x = leeNmap(await (await pideLocal('/resultado')).text(), kev);
      if (tipoActual === 'ipscan') { $('res-lo').innerHTML = `<p class="nota">${avisoNivel(nivelActual)}</p>` + informeIpScan(x); pivotes(); return; }
      $('res-lo').innerHTML = `<p class="nota">${NOMBRE[tipoActual] || 'Escaneo'} · ${avisoNivel(nivelActual)}</p>` + informeLocal(x);
      ofrece('res-lo', hallNmap(x, kev));
    } catch (e) { di('res-lo', 'No se pudo leer el resultado', e instanceof Aviso ? e.message : 'Repite el escaneo.'); }
  };
  const bloquea = on => { $('res-lo').closest('#local').querySelectorAll('#lo-completo, .tipo').forEach(b => b.disabled = on); $('lo-cancel').hidden = !on; };
  const mira = async inicial => {
    clearTimeout(reloj); let s;
    try { s = await (await pideLocal('/estado')).json(); } catch (e) {
      $('lo-estado').className = 'est'; $('lo-estado').textContent = e instanceof Aviso ? e.message : 'Escáner sin conectar. Abre «Iniciar escaner» en tu equipo.'; bloquea(false);
      if (corriendo) { corriendo = false; di('res-lo', 'Se perdió la conexión con el escáner', 'Comprueba que su ventana siga abierta.'); } return false; }
    $('lo-estado').className = 'est si'; $('lo-estado').textContent = 'Escáner conectado'; $('lo-guia').open = false;
    $('lo-aut').textContent = 'Objetivos autorizados: ' + s.objetivos.join(', ') + '. Se cambian en la ventana del escáner.';
    $('lo-lista').innerHTML = s.objetivos.map(o => `<option value="${esc(o)}">`).join('');
    if (!$('lo-obj').value && s.objetivos[0]) $('lo-obj').value = s.objetivos[0];
    bloquea(!!s.trabajo);
    if (s.trabajo) {
      corriendo = true; tipoActual = s.trabajo.tipo || tipoActual; nivelActual = s.trabajo.intensidad || nivelActual;
      const m = Math.max(0, Math.round((Date.now() - Date.parse(s.trabajo.inicio)) / 1000));
      const partes = tipoActual === 'completo' ? ' Hace las cuatro partes (equipos, puertos, huella y fallas) en una pasada.' : '';
      di('res-lo', `${NOMBRE[tipoActual] || 'Escaneo'} en curso sobre ${s.trabajo.objetivo}…`, `Van ${Math.floor(m / 60)} min ${m % 60} s.${partes} Un equipo tarda unos minutos; una red completa puede tardar más.`); reloj = setTimeout(mira, 3000);
    } else if (corriendo || (inicial && s.hayResultado)) { corriendo = false; if (s.error) di('res-lo', s.error, 'Mira la ventana del escáner e inténtalo de nuevo.'); else await muestra(); }
    return true;
  };
  async function run(tipo) {
    try {
      if (corriendo) return;
      const objetivo = $('lo-obj').value.trim(); if (!objetivo) throw new Aviso('Escribe tu equipo o una IP autorizada en el cuadro de arriba.');
      tipoActual = tipo; nivelActual = document.querySelector('input[name=lo-nivel]:checked')?.value || 'suave';
      di('res-lo', `Enviando ${NOMBRE[tipo] || tipo}…`);
      await pideLocal('/escanear', { method: 'POST', body: JSON.stringify({ tipo, intensidad: nivelActual, objetivo, puerto: 0 }) });
      corriendo = true; await mira();
    } catch (x) { if (x instanceof Aviso) di('res-lo', 'No se pudo escanear', x.message); else { $('lo-guia').open = true; $('res-lo').innerHTML = `<div><h3>El escáner no está conectado</h3><p>Ábrelo en tu equipo. Si aún no lo tienes:</p><p><a class="btn-pri" href="escaner-portal.zip">Descargar el escáner</a></p></div>`; } }
  }
  $('lo-completo').addEventListener('click', () => run('completo'));
  $('f-lo').querySelectorAll('.tipo').forEach(b => b.addEventListener('click', () => run(b.dataset.tipo)));
  $('lo-cancel').addEventListener('click', async () => { if (!corriendo) return; corriendo = false; try { await pideLocal('/cancelar', { method: 'POST' }); } catch { } di('res-lo', 'Escaneo cancelado'); mira(); });
  let visto = false; const entra = () => { if (location.hash === '#local' && !visto && guarda.lee('escaner')) { visto = true; mira(true); } if (location.hash !== '#local') visto = false; };
  addEventListener('hashchange', entra); entra();
}

// Escaneo en la nube: el portal dispara un flujo de GitHub Actions (repo privado) que corre
// Nmap o Nuclei contra un objetivo AUTORIZADO y guarda el resultado; aquí lo leemos con el token.
const REPO_MOTOR = 'AndMar08/portal-motor-escaneo';
function nube(explotadas) {
  const kev = new Set(explotadas.map(f => f.id));
  const repoMotor = () => guarda.lee('repo-motor') || REPO_MOTOR;
  const api = () => `https://api.github.com/repos/${repoMotor()}`;
  const espera = ms => new Promise(r => setTimeout(r, ms));
  const estado = () => { const t = guarda.lee('gh-token-motor');
    $('nu-estado').innerHTML = `<p class="est ${t ? 'si' : ''}">${t ? 'GitHub (repositorio privado del motor): conectado en este navegador' : 'GitHub: sin conectar. Hazlo abajo, en «Conexión con el motor».'}</p><p class="est si">Repositorio del motor: ${esc(repoMotor())}</p>`;
    $('nu-olvidar').hidden = !t; if (!t) $('nu-con').open = true; if ($('nu-repo')) $('nu-repo').value = repoMotor(); };
  $('f-nu-token').addEventListener('submit', e => { e.preventDefault();
    const v = $('nu-token').value.trim(), r = $('nu-repo').value.trim();
    if (r && !repoOk(r)) return di('res-nu', 'El nombre del repositorio no es válido', 'Debe ser usuario/repositorio, como AndMar08/portal-motor-escaneo.');
    if (!/^github_pat_\w{20,}$/.test(v)) return di('res-nu', 'Ese código no parece correcto', 'Debe empezar por github_pat_ (token «fine-grained»).');
    if (!guarda.pon('gh-token-motor', v)) return di('res-nu', 'Tu navegador no dejó guardar el código');
    if (r) guarda.pon('repo-motor', r);
    $('nu-token').value = ''; $('nu-con').open = false; $('res-nu').innerHTML = ''; estado(); });
  $('nu-olvidar').addEventListener('click', () => { guarda.pon('gh-token-motor', ''); estado(); });
  const P = { auto: 'misitio.com', nmap: '203.0.113.10 o misitio.com', 'nmap-rapido': '203.0.113.10 o misitio.com', nuclei: 'https://misitio.com', zap: 'https://misitio.com' };
  $('nu-her').addEventListener('input', () => { $('nu-obj').placeholder = P[$('nu-her').value] || 'misitio.com'; });
  let ocupado = false;
  $('f-nu').addEventListener('submit', async e => {
    e.preventDefault(); if (ocupado) return;
    let obj = $('nu-obj').value.trim(); const her = $('nu-her').value;
    if (her === 'nuclei') { try { obj = new URL(/^https?:\/\//i.test(obj) ? obj : 'https://' + obj).origin; } catch { return di('res-nu', 'Para Nuclei escribe una dirección web', 'Algo como https://misitio.com.'); } }
    else { obj = obj.replace(/^https?:\/\//i, '').replace(/\/.*$/, ''); }
    if (!/^[A-Za-z0-9._:-]+(\/[0-9]{1,3})?$/.test(her === 'nuclei' ? obj.replace(/^https?:\/\//i, '') : obj)) return di('res-nu', 'Objetivo no válido', 'Escribe un dominio, una IP o un rango como 203.0.113.0/28, sin espacios.');
    if (/^(localhost|127\.|0\.|169\.254\.)/.test(obj.replace(/^https?:\/\//i, ''))) return di('res-nu', 'Ese objetivo no está permitido');
    if (!$('nu-aut').checked) return di('res-nu', 'Falta confirmar la autorización', 'Marca la casilla. Solo puedes escanear objetivos tuyos o con permiso por escrito.');
    const t = guarda.lee('gh-token-motor'); if (!t) { $('nu-con').open = true; di('res-nu', 'Falta conectar GitHub', 'El escaneo en la nube necesita conectar tu GitHub una vez en este navegador (abajo, en «Conexión con el motor»). En un equipo o dirección nuevos hay que volver a conectarlo.'); $('nu-con').scrollIntoView({ behavior: 'smooth', block: 'center' }); return; }
    const cab = { Authorization: `Bearer ${t}`, Accept: 'application/vnd.github+json' };
    const id = 'esc-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const envio = her === 'nuclei' ? obj : obj;
    ocupado = true; $('nu-btn').disabled = true; di('res-nu', 'Enviando el escaneo a la nube…');
    try {
      const [s] = await pide(`${api()}/actions/workflows/escanear.yml/dispatches`, { method: 'POST', headers: { ...cab, 'Content-Type': 'application/json' }, body: JSON.stringify({ ref: 'main', inputs: { id, objetivo: envio, herramienta: her, autorizado: 'si' } }) });
      if (s === 401) throw new Aviso('GitHub no reconoce el código. Puede haber caducado: crea otro.');
      if (s === 403 || s === 404) throw new Aviso('El código no tiene permiso sobre el repositorio del motor, o el repositorio no existe. Revisa los pasos de «Conexión con el motor».');
      if (s >= 300) throw new Aviso('GitHub rechazó el escaneo. Inténtalo en unos minutos.');
      guardaPend({ id, objetivo: envio, herramienta: her, t: Date.now() });
      di('res-nu', 'Escaneando en la nube…', ({ nuclei: 'Nuclei tarda varios minutos.', zap: 'ZAP recorre el sitio: tarda varios minutos.', auto: 'El escaneo automático tarda varios minutos.' }[her] || 'Nmap tarda de 1 a 3 minutos.') + ' Puedes cerrar esta página: el escaneo sigue en la nube y lo ves en «Ver escaneos anteriores».');
      for (let i = 0; i < 60; i++) {
        await espera(10000);
        const [c, r] = await pide(`${api()}/contents/resultados/${id}.json?t=${Date.now()}`, { headers: { ...cab, Accept: 'application/vnd.github.raw+json' } }).catch(() => [0, null]);
        if (c === 200 && r && r.id === id) return void muestraNube(r, kev);
      }
      throw new Aviso('Tardó más de lo normal, pero sigue corriendo en la nube. El resultado queda guardado: en un par de minutos pulsa «Ver escaneos anteriores» aquí abajo para abrirlo (no hace falta lanzarlo otra vez).');
    } catch (x) { di('res-nu', 'No se pudo completar', x instanceof Aviso ? x.message : SIN_RED); } finally { ocupado = false; $('nu-btn').disabled = false; }
  });
  // Escaneos lanzados desde este navegador (para mostrar su alcance mientras corren), guardados localmente
  const PEND = 'escaneos-mios';
  const leePend = () => { try { return JSON.parse(guarda.lee(PEND) || '[]'); } catch { return []; } };
  const guardaPend = e => { const l = leePend().filter(x => x.id !== e.id && Date.now() - x.t < 3600000); l.push(e); guarda.pon(PEND, JSON.stringify(l.slice(-30))); };
  const minutos = ms => { const m = Math.max(0, Math.round(ms / 60000)); return m < 1 ? 'menos de 1 min' : m === 1 ? '1 min' : m + ' min'; };
  const ESTRUN = { queued: 'En cola', in_progress: 'Corriendo', completed: 'Terminado' };
  let hist = [], timer = 0;
  const verResultado = r => { muestraNube(r, kev); $('res-nu').scrollIntoView({ behavior: 'smooth', block: 'start' }); };
  async function historial() {
    clearTimeout(timer); timer = 0;
    const t = guarda.lee('gh-token-motor');
    if (!t) { $('nu-con').open = true; $('res-hist').hidden = false; return di('res-hist', 'Falta conectar GitHub', 'Conéctalo abajo, en «Conexión con el motor».'); }
    const cab = { Authorization: `Bearer ${t}`, Accept: 'application/vnd.github+json' };
    $('res-hist').hidden = false; if (!$('res-hist').dataset.cargado) di('res-hist', 'Cargando tus escaneos…');
    try {
      // 1) Escaneos EN CURSO: ejecuciones de GitHub Actions aún no terminadas, con su alcance (si lo lanzaste desde aquí)
      const pend = leePend();
      const [cr, runs] = await pide(`${api()}/actions/workflows/escanear.yml/runs?per_page=12&t=${Date.now()}`, { headers: cab }).catch(() => [0, null]);
      let curso = [];
      if (cr === 200 && runs && Array.isArray(runs.workflow_runs)) {
        curso = runs.workflow_runs.filter(r => r.status !== 'completed');
        for (const r of curso) {
          const m = pend.map(p => ({ p, d: Math.abs(Date.parse(r.created_at) - p.t) })).filter(x => x.d < 180000).sort((a, b) => a.d - b.d)[0];
          r._obj = m ? m.p.objetivo : null; r._her = m ? m.p.herramienta : null;
          if (r.status === 'in_progress') { const [, j] = await pide(`${api()}/actions/runs/${r.id}/jobs`, { headers: cab }).catch(() => [0, null]); r._paso = j && j.jobs && j.jobs[0] ? (j.jobs[0].steps || []).filter(s => s.status === 'in_progress').map(s => s.name)[0] : null; }
        }
      }
      // 2) Escaneos TERMINADOS: resultados guardados en el repo privado
      const [c, lista] = await pide(`${api()}/contents/resultados?t=${Date.now()}`, { headers: cab });
      if (c === 401) throw new Aviso('GitHub no reconoce el código. Puede haber caducado: crea otro.');
      let archivos = (c === 200 && Array.isArray(lista)) ? lista.filter(f => f.name.endsWith('.json') && f.name !== '.gitkeep').slice(-40) : [];
      hist = (await Promise.all(archivos.map(async f => {
        const [s, r] = await pide(`${api()}/contents/resultados/${encodeURIComponent(f.name)}?t=${Date.now()}`, { headers: { ...cab, Accept: 'application/vnd.github.raw+json' } }).catch(() => [0, null]);
        return s === 200 && r && typeof r === 'object' ? r : null;
      }))).filter(Boolean).sort((a, b) => (b.terminado || '').localeCompare(a.terminado || ''));

      const htmlCurso = curso.length ? `<h3>En curso (${curso.length})</h3><p class="nota">Corren en la nube de GitHub: puedes cerrar la página y seguirán. Esta lista se actualiza sola.</p><table class="stack"><thead><tr><th scope="col">Objetivo</th><th scope="col">Tipo</th><th scope="col">Estado</th><th scope="col">Lleva</th><th scope="col">Paso</th></tr></thead><tbody>${curso.map(r => `<tr><td data-l="Objetivo"><b>${esc(r._obj || 'Escaneo (lanzado en otra sesión)')}</b></td><td data-l="Tipo"><span class="fijo">${esc(r._her || '—')}</span></td><td data-l="Estado"><span class="et">${ESTRUN[r.status] || r.status}</span></td><td data-l="Lleva">${esc(minutos(Date.now() - Date.parse(r.run_started_at || r.created_at)))}</td><td data-l="Paso">${esc(r._paso || (r.status === 'queued' ? 'esperando turno' : '—'))}</td></tr>`).join('')}</tbody></table>` : '';
      const htmlHist = hist.length ? `<h3>Terminados (${hist.length})</h3><p class="nota">Guardados en tu repositorio privado. Pulsa «Ver» para abrir los hallazgos y pasarlos a tu lista.</p><table class="stack"><thead><tr><th scope="col">Objetivo</th><th scope="col">Fecha</th><th scope="col">Tipo</th><th scope="col">Estado</th><th scope="col">Hallazgos</th><th scope="col"></th></tr></thead><tbody>${hist.map((r, i) => `<tr><td data-l="Objetivo"><b>${esc(r.objetivo || '—')}</b></td><td data-l="Fecha">${esc(r.terminado ? momento(Date.parse(r.terminado)) : '—')}</td><td data-l="Tipo"><span class="fijo">${esc(r.herramienta || '—')}</span></td><td data-l="Estado"><span class="et ${r.estado === 'ok' ? '' : 'r'}">${r.estado === 'ok' ? 'Completado' : 'Falló'}</span></td><td data-l="Hallazgos">${r.hallazgos ? r.hallazgos.length : '—'}</td><td><button type="button" class="sec hist-ver" data-i="${i}">Ver</button></td></tr>`).join('')}</tbody></table>` : '';
      $('res-hist').dataset.cargado = '1';
      $('res-hist').innerHTML = (htmlCurso + htmlHist) || '<p>Todavía no hay escaneos. Lanza uno arriba y aquí lo verás, en curso y al terminar.</p>';
      $('res-hist').querySelectorAll('.hist-ver').forEach(b => b.addEventListener('click', () => verResultado(hist[+b.dataset.i])));
      // Autoactualizar mientras haya alguno en curso y la sección esté visible
      if (curso.length && !$('nube').hidden) timer = setTimeout(historial, 15000);
    } catch (x) { di('res-hist', 'No se pudo cargar', x instanceof Aviso ? x.message : SIN_RED); }
  }
  $('nu-hist-btn').addEventListener('click', () => { $('res-hist').dataset.cargado = ''; historial(); });
  estado();
}
const marcaKev = (hall, kev) => hall.forEach(h => { if ((h.refs || []).some(c => kev.has(c)) && h.sev !== 'Crítica') { h.sev = 'Crítica'; h.desc = (h.desc || '') + ' Está en la lista de ataques confirmados de CISA.'; } });
const pintaHall = (hall, titulo, sub) => { const orden = h => Motor.SEV.indexOf(h.sev); hall.sort((a, b) => orden(a) - orden(b));
  $('res-nu').innerHTML = `<div${hall.some(h => h.sev === 'Alta' || h.sev === 'Crítica') ? ' class="mala"' : ''}><h3>${esc(titulo)}</h3>${sub ? `<p>${sub}</p>` : ''}${hall.slice(0, 80).map(h => `<div class="hall"><span class="sv"><i class="s${Motor.SEV.indexOf(h.sev)}"></i>${esc(h.sev)}</span> <b>${esc(h.titulo)}</b>${h.activo ? ` <code>${esc(h.activo)}</code>` : ''}${h.desc ? `<br>${esc(h.desc)}` : ''}${h.evidencia ? `<details><summary>Ver detalle</summary><pre class="sal">${esc(h.evidencia.slice(0, 3000))}</pre></details>` : ''}</div>`).join('')}</div>`;
  ofrece('res-nu', hall); };
function muestraNube(r, kev) {
  if (r.estado !== 'ok') return di('res-nu', 'El escaneo no se completó', 'La herramienta falló o el objetivo no respondió. Revisa el objetivo e inténtalo otra vez.');
  try {
    if (r.formato === 'auto' || r.formato === 'zap' || (Array.isArray(r.hallazgos) && r.formato !== undefined && !String(r.formato).startsWith('nmap') && r.formato !== 'nuclei-jsonl')) {
      const hall = (r.hallazgos || []).map(h => Motor.hallazgo(h.titulo, h.sev, h.donde, h.fuente || 'Escaneo en la nube', { desc: h.desc, evidencia: h.evidencia, reco: h.reco, refs: h.refs }));
      marcaKev(hall, kev);
      const nombre = r.formato === 'zap' ? 'ZAP (revisión pasiva)' : 'Escaneo automático desde la nube';
      if (!hall.length) return di('res-nu', 'Escaneo terminado sin hallazgos', `No se detectó nada que reportar en <code>${esc(r.objetivo)}</code>. Recuerda que desde la nube solo se revisa la web (80/443); para puertos internos usa Red local.`);
      return void pintaHall(hall, `${hall.length} ${hall.length === 1 ? 'hallazgo' : 'hallazgos'} en ${r.objetivo}`, `${nombre}. Revisa y agrega a tus hallazgos lo que confirmes.`);
    }
    if (String(r.formato || '').startsWith('nmap')) { const x = leeNmap(r.crudo || '', kev); $('res-nu').innerHTML = informeLocal(x); ofrece('res-nu', hallNmap(x, kev)); return; }
    const im = Motor.importa(r.crudo || ''), hall = im.hallazgos || [];
    marcaKev(hall, kev);
    pintaHall(hall, hall.length ? `${hall.length} ${hall.length === 1 ? 'hallazgo' : 'hallazgos'} (${im.nombre})` : 'Sin hallazgos', `Objetivo: ${esc(r.objetivo)}.`);
  } catch { di('res-nu', 'No se pudo leer el resultado', 'El formato no se reconoció.'); }
}

const HERR = new Set(['probar-url', 'sandbox', 'web', 'equipo', 'red', 'local', 'nube', 'api', 'codigo', 'dinamico', 'importar', 'correlador']);
const VISTAS = [...document.querySelectorAll('main>section')].map(s => s.id);
const ALIAS = { criticas: ['vulnerabilidades', 'crit'], fabricantes: ['vulnerabilidades', 'fab'], alertas: ['vulnerabilidades', 'ale'] };
function tabVuln(name) {
  document.querySelectorAll('#vulnerabilidades .tab').forEach(b => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  document.querySelectorAll('#vulnerabilidades .tabpanel').forEach(p => { p.hidden = p.dataset.panel !== name; });
}
document.querySelectorAll('#vulnerabilidades .tab').forEach(b => b.addEventListener('click', () => tabVuln(b.dataset.tab)));
function ruta() {
  const id = location.hash.slice(1), al = ALIAS[id], v = al ? al[0] : (VISTAS.includes(id) ? id : 'panel');
  VISTAS.forEach(x => { $(x).hidden = x !== v; });
  if (al) tabVuln(al[1]);
  document.querySelectorAll('header nav a').forEach(a => { if (a.hash === '#' + (HERR.has(v) ? 'analizar' : v)) { a.setAttribute('aria-current', 'page'); a.parentNode.scrollLeft = a.offsetLeft - 40; } else a.removeAttribute('aria-current'); });
  scrollTo(0, 0);
  if (v === 'web') tuConexion();
}
addEventListener('hashchange', ruta); ruta();

function graficas(k) {
  const sem = Array(12).fill(0), marca = {};
  for (const f of k) { const d = Math.max(0, hace(f.alta)); if (d < 84) sem[11 - Math.floor(d / 7)]++; if (d < 90) marca[f.marca] = (marca[f.marca] || 0) + 1; }
  const max = Math.max(1, ...sem), ini = i => { const d = new Date(hoy); d.setDate(d.getDate() - (11 - i) * 7 - 6); return d.toLocaleDateString('es', { day: 'numeric', month: 'short' }); };
  $('g-semana').innerHTML = sem.map((n, i) => `<div title="7 días desde el ${ini(i)}: ${n}">${n}<i style="height:${n / max * 86}%"></i></div>`).join('');
  $('g-semana').insertAdjacentHTML('afterend', `<div class="eje"><span>${ini(0)}</span><span>Últimos 7 días</span></div>`);
  const top = Object.entries(marca).sort((a, b) => b[1] - a[1]).slice(0, 7);
  $('g-marca').innerHTML = top.map(([m, n]) => `<div title="${esc(m)}: ${n}">${esc(m)}<span><i style="width:${n / top[0][1] * 85}%"></i>${n}</span></div>`).join('');
}

const trae = n => fetch('data/' + n, { cache: 'no-cache' }).then(r => { if (!r.ok) throw Error(n); return r.json(); });
Promise.all([trae('portal.json'), trae('lista_negra.json'), trae('analisis.json'), trae('fabricantes.json')]).then(([p, lista, analisis, fab]) => {
  fab = fab.filter(f => /^https:\/\//.test(f.enlace));
  const k = p.explotadas;
  $('sello').textContent = `Actualizado: ${momento(p.actualizado)}. ${lista.length.toLocaleString('es')} URL en la lista negra.`;
  graficas(k);
  // Posible día cero: entró en KEV a los pocos días de publicarse (o antes); el plazo está en scripts/actualizar.py
  const cero = f => p.fechas[f.id]?.publicada && (local(f.alta) - local(p.fechas[f.id].publicada)) / 864e5 <= p.dias_cero;
  const pk = () => { const q = sinAcento($('q-k').value.trim()), d = +$('d-k').value, r = $('r-k').checked;
    tabla($('t-k'), [
      ['Producto', f => `<details><summary><b>${esc(f.marca)} ${esc(f.producto)}</b></summary><p>${esc(f.resumen)}</p></details>${cero(f) ? '<span class="et r">Posible día cero</span>' : ''}${f.ransomware ? '<span class="et">Ransomware</span>' : ''}`],
      ['CVE', f => `<a class="fijo" href="${nvd(f.id)}" target="_blank" rel="noopener">${esc(f.id)}</a>`],
      ['Confirmada', f => `<span class="fijo">${fecha(f.alta)}</span>`],
      ['Probabilidad', f => pct(p.epss[f.id])],
      ['Matriz', f => btnM(`${f.marca} ${f.producto}: ${f.nombre || f.resumen || 'vulnerabilidad bajo ataque'}`, 'Crítica', 'CISA KEV', `${f.marca} ${f.producto}`, f.id, `${f.resumen || ''} Está bajo ataque confirmado (catálogo KEV de CISA).`)]],
      k.filter(f => hace(f.alta) < d && (!r || f.ransomware) && (!q || sinAcento(`${f.id} ${f.marca} ${f.producto} ${f.nombre}`).includes(q))), 'Nada coincide con ese filtro. Prueba un periodo más largo.'); };
  ['q-k', 'd-k', 'r-k'].forEach(i => $(i).addEventListener('input', pk)); pk();
  const pc = () => { const q = sinAcento($('q-c').value.trim());
    tabla($('t-c'), [['CVE', f => `<a class="fijo" href="${nvd(f.id)}" target="_blank" rel="noopener">${esc(f.id)}</a>`], ['Resumen', f => esc(f.resumen)], ['CVSS', f => esc(f.cvss ?? 'sin dato')],
      ['Probabilidad', f => pct(p.epss[f.id])], ['Publicada', f => `<span class="fijo">${fecha(f.publicada)}</span>`],
      ['Matriz', f => btnM(f.resumen || f.id, f.cvss >= 9 ? 'Crítica' : 'Alta', 'CVE crítico (NVD)', '', f.id, `${f.resumen || ''} CVE crítico reciente (CVSS ${f.cvss ?? '—'}).`)]],
      p.criticas.filter(f => !q || sinAcento(f.id + ' ' + f.resumen).includes(q)), p.criticas.length ? 'Nada coincide con esa búsqueda.' : 'Todavía no hay datos de NVD. Aparecerán en la próxima actualización.', 15); };
  $('q-c').addEventListener('input', pc); pc();
  $('s-l').insertAdjacentHTML('beforeend', [...new Set(lista.map(f => f.fuente))].sort().map(s => `<option>${esc(s)}</option>`).join(''));
  const pl = () => { const q = sinAcento(reactiva($('q-l').value)), s = $('s-l').value;
    tabla($('t-l'), [['URL', f => esc(desactiva(f.url))], ['Tipo', f => `<span class="fijo">${esc(f.tipo)}</span>`], ['Fuente', f => `<span class="fijo">${esc(f.fuente)}</span>`], ['Vista', f => `<span class="fijo">${fecha(f.vista)}</span>`], ['Verificar', f => { let d = ''; try { d = new URL(f.url).hostname; } catch { } return d ? `<a href="https://urlscan.io/search/#${encodeURIComponent('page.domain:' + d)}" target="_blank" rel="noopener">urlscan</a>` : ''; }]],
      lista.filter(f => (!s || f.fuente === s) && (!q || sinAcento(f.url).includes(q))), 'Nada coincide. No aparecer aquí no significa que sea segura.'); };
  ['q-l', 's-l'].forEach(i => $(i).addEventListener('input', pl)); pl();
  const E = { ok: 'Funciona', error: 'No respondió', sin_clave: 'Falta la clave gratuita' };
  tabla($('t-f'), [['Fuente', f => esc(f[0])], ['Estado', f => E[f[1].estado] || ''], ['Última lectura', f => esc(momento(f[1].ultima))]], Object.entries(p.fuentes), '');
  validador(lista, analisis);
  escaneos(k);
  puenteLocal(p, fab);
  nube(k);
  sandbox(p, analisis);
  avisosFabricantes(p, fab);
  alertas(p, fab);
  cajitas(p, lista, analisis, fab);
  herramientas(k, p.criticas, p.epss, fab);
}).catch(e => { console.error(e); ruta(); $('sello').textContent = 'No se pudieron cargar los datos. Recarga la página.'; });

// Entrada única: detecta el tipo de objetivo y lleva a la herramienta correcta, con el valor precargado
(function () {
  const F = document.getElementById('f-obj'); if (!F) return;
  const ip4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  const priv = ip => /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
  const ir = (hash, campo, val, msg) => {
    if (campo && document.getElementById(campo) && val) { const el = document.getElementById(campo); el.value = val; try { el.dispatchEvent(new Event('input')); } catch { } }
    const d = document.getElementById('obj-ayuda'); d.hidden = false;
    d.innerHTML = `<div><h3>${esc(msg)}</h3><p><a class="btn-pri" href="#${hash}">Continuar →</a></p></div>`;
  };
  F.addEventListener('submit', e => {
    e.preventDefault();
    const v = document.getElementById('obj-entrada').value.trim(); if (!v) return;
    const host = v.replace(/^[a-z][\w+.-]*:\/\//i, '').split(/[\/?#]/)[0].split(':')[0];
    const cidr = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(v) || /^\d{1,3}(\.\d{1,3}){3}\s*-\s*\d{1,3}$/.test(v);
    const interno = () => { if (window.panelInterno) return window.panelInterno(v); const d = document.getElementById('obj-ayuda'); d.hidden = false; d.innerHTML = `<div><h3>Es una red o IP interna</h3><p>Una página web, por seguridad del navegador, <b>no puede ver una red privada</b>. Escanéala con tu herramienta (Nmap, Greenbone, Nessus, Burp, ZAP…) y <b>sube el informe aquí</b>: el portal lo desglosa por equipo y gravedad, y lo lleva a la matriz y al informe.</p><p><a class="btn-pri" href="#importar">Subir un informe →</a></p></div>`; };
    if (/\.(json|ya?ml)(\?|$)/i.test(v) || /openapi|swagger/i.test(v)) return ir('api', '', '', 'Parece una API. Pega o carga la especificación OpenAPI/Swagger en APIs.');
    if (cidr) return interno();
    if (ip4.test(host)) return priv(host) ? interno() : ir('equipo', 'host', host, 'Es una IP pública. Revisión rápida con Shodan; para ir a fondo, usa el Escaneo en la nube.');
    if (/^https?:\/\//i.test(v)) return ir('probar-url', 'url', v, 'Es un enlace. Se revisa en Probar URL y, a fondo, en el Sandbox.');
    if (/\.[a-z]{2,}$/i.test(host)) return ir('web', 'dominio', host, 'Es un sitio web. Nota de seguridad y protección del correo en Portales web.');
    const d = document.getElementById('obj-ayuda'); d.hidden = false;
    d.innerHTML = '<div><h3>No reconocí el objetivo</h3><p>Escribe una IP (privada 10.x/192.168.x o pública), una red como 192.168.1.0/24, un sitio (misitio.com), un enlace (https://…) o una API (.json/.yaml).</p></div>';
  });
})();

// «Este equipo»: solo lo que el navegador deja ver. No es un escaneo.
(function () {
  const det = document.getElementById('este-equipo'); if (!det) return;
  let hecho = false;
  const navegador = () => {
    const ua = navigator.userAgent; let n = 'Navegador', v = '';
    let m;
    if ((m = ua.match(/Edg\/(\d+)/))) { n = 'Microsoft Edge'; v = m[1]; }
    else if ((m = ua.match(/OPR\/(\d+)/))) { n = 'Opera'; v = m[1]; }
    else if ((m = ua.match(/Chrome\/(\d+)/))) { n = 'Chrome'; v = m[1]; }
    else if ((m = ua.match(/Firefox\/(\d+)/))) { n = 'Firefox'; v = m[1]; }
    else if ((m = ua.match(/Version\/(\d+).*Safari/))) { n = 'Safari'; v = m[1]; }
    return { n, v: +v || 0 };
  };
  const so = () => { const u = navigator.userAgent; if (/Windows NT 10/.test(u)) return 'Windows 10/11'; if (/Windows/.test(u)) return 'Windows'; if (/Android/.test(u)) return 'Android'; if (/iPhone|iPad/.test(u)) return 'iOS'; if (/Mac OS X/.test(u)) return 'macOS'; if (/Linux/.test(u)) return 'Linux'; return 'desconocido'; };
  const MIN = { Chrome: 131, Edge: 131, Firefox: 133, Safari: 17, Opera: 115 }; // referencia aproximada
  const carga = async () => {
    if (hecho) return; hecho = true;
    const b = navegador(), viejo = MIN[b.n] && b.v && b.v < MIN[b.n];
    const li = (k, val) => `<tr><td><b>${esc(k)}</b></td><td>${esc(val)}</td></tr>`;
    let ipv4 = '—', ipv6 = '—';
    try { ipv4 = (await (await fetch('https://api4.ipify.org?format=json')).json()).ip; } catch { ipv4 = 'no disponible'; }
    try { ipv6 = (await (await fetch('https://api6.ipify.org?format=json')).json()).ip; } catch { ipv6 = 'no disponible (o sin IPv6)'; }
    document.getElementById('ee-cont').innerHTML = `<table class="stack"><tbody>
      ${li('Navegador', `${b.n}${b.v ? ' ' + b.v : ''}${viejo ? ' — podría estar desactualizado (versión aproximada de referencia: ' + MIN[b.n] + '+)' : ''}`)}
      ${li('Sistema (aproximado)', so())}
      ${li('IP pública (IPv4)', ipv4)}
      ${li('IP pública (IPv6)', ipv6)}
      ${li('Idioma', navigator.language || '—')}
    </tbody></table>${viejo ? '<p class="nota">Tu navegador podría estar desactualizado; actualízalo para estar protegido. La referencia es aproximada.</p>' : ''}`;
  };
  det.addEventListener('toggle', () => { if (det.open) carga(); });
})();

// Opción A: puente pegable (PowerShell puro, sin instalar ni administrador). Habla con 127.0.0.1:8765.
function puenteLocal(p, fab) {
  const base = 'http://127.0.0.1:8765';
  const feeds = { explotadas: p.explotadas, criticas: p.criticas, epss: p.epss, fabricantes: fab };
  let code = guarda.lee('puente'); if (!code) { code = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join(''); guarda.pon('puente', code); }
  let plantilla = null, timer = 0, conectado = false;
  const pide = async (ruta) => { const x = await fetch(base + ruta, { headers: { 'X-Codigo': code }, cache: 'no-store', referrerPolicy: 'no-referrer' }); if (!x.ok) throw new Aviso(x.status === 403 ? 'El puente no reconoció el código. Cierra la ventana de PowerShell y pega el comando otra vez.' : 'El puente no respondió bien.'); return x.json(); };

  const alcanceEscucha = (dir) => { const a = String(dir || '').trim(); if (a === '0.0.0.0' || a === '::' || a === '') return '<span class="et">visible en la red</span>'; if (a === '127.0.0.1' || a === '::1') return '<span class="men">solo local</span>'; return `<span class="et">${esc(a)}</span>`; };
  const soSinSoporte = (so) => /Windows 10|Windows 8|Windows 7|Windows Vista|Windows XP|Server 2008|Server 2012/i.test(so || '');
  const inventarioHtml = (d) => {
    const svc = (d.servicios || []).filter(s => s.puerto && +s.puerto !== 8765); // 8765 es el propio puente
    return `<table class="stack"><tbody>
      <tr><td><b>Equipo</b></td><td>${esc(d.equipo || '—')}</td></tr>
      <tr><td><b>Sistema</b></td><td>${esc(d.so || '—')} ${esc(d.version || '')}</td></tr>
      <tr><td><b>Usuario</b></td><td>${esc(d.usuario || '—')}</td></tr>
      <tr><td><b>Servicios a la escucha</b></td><td>${svc.length ? svc.map(s => `${s.puerto} <span class="men">${esc(s.proceso || '')}</span> ${alcanceEscucha(s.direccion)}`).join('<br>') : 'ninguno visible'}</td></tr>
      <tr><td><b>Programas instalados</b></td><td>${(d.programas || []).length}</td></tr>
      <tr><td><b>Últimas actualizaciones</b></td><td>${(d.actualizaciones || []).slice(0, 6).map(esc).join('<br>') || '—'}</td></tr>
    </tbody></table>${soSinSoporte(d.so) ? `<p class="nota"><b>Atención:</b> ${esc(d.so)} podría estar fuera de soporte. Confirma si tiene soporte extendido (ESU); si no, no recibe parches de seguridad.</p>` : ''}${d.nota ? `<p class="nota">${esc(d.nota)}</p>` : ''}`;
  };
  // Procesos/servicios genéricos de Windows: nombres demasiado comunes para cruzar sin falsos positivos.
  const GENERICOS = new Set(['system', 'services', 'svchost', 'lsass', 'wininit', 'csrss', 'smss', 'spoolsv', 'conhost', 'dwm', 'explorer', 'taskhostw', 'runtimebroker', 'searchindexer', 'wmiprvse', 'dllhost', 'winlogon', 'fontdrvhost', 'ctfmon', 'sihost', 'rundll32', 'registry', 'powershell', 'cmd', 'msmpeng', 'securityhealthservice', 'audiodg', 'mdnsresponder']);
  // Cruce HONESTO: solo PROGRAMAS instalados (nombre+versión), nunca nombres de procesos.
  // No podemos confirmar por versión con los catálogos actuales (no traen rangos CPE),
  // así que TODO sale como «Por revisar»: nunca Crítica, nunca «bajo ataque», y no se agrega solo.
  const correlaEquipo = (d) => {
    const vistos = new Set(), out = [];
    for (const pr of (d.programas || [])) {
      const nom = (pr.nombre || '').trim(), ver = (pr.version || '').trim();
      if (nom.length < 4 || GENERICOS.has(nom.toLowerCase())) continue;
      const k = nom.toLowerCase(); if (vistos.has(k)) continue;
      const r = Motor.correlaciona(nom, ver, feeds);
      if (!r.hallazgos.length) continue;
      vistos.add(k);
      const ids = [...new Set(r.hallazgos.flatMap(h => [...(h.refs || []).map(u => u.split('/').pop()), ...((h.evidencia || '').match(/CVE-\d{4}-\d+/g) || [])]))].filter(x => /^CVE-/.test(x));
      out.push({
        ...Motor.hallazgo(`Por revisar: ${nom}${ver ? ' ' + ver : ''} aparece en ${ids.length} aviso${ids.length === 1 ? '' : 's'}`, 'Informativa', `${d.equipo || 'equipo'}: ${nom}`, 'Puente local (por revisar)',
          { desc: `El catálogo menciona «${nom}». No se pudo confirmar por versión si ${ver ? 'la versión ' + ver + ' ' : ''}está afectada: hay que verificarlo manualmente en NVD antes de reportarlo.`,
            evidencia: ids.slice(0, 15).join(', '),
            reco: 'Verifica en NVD si tu versión entra en el rango afectado; si entra, actualiza.',
            refs: ids.slice(0, 5).map(c => `https://nvd.nist.gov/vuln/detail/${c}`) }),
        estado: 'Por revisar'
      });
    }
    return out;
  };
  const verEquipo = async (cont) => {
    cont.innerHTML = '<p class="est">Leyendo este equipo…</p>';
    try {
      const d = await pide('/equipo');
      const revisar = correlaEquipo(d);
      const svc = (d.servicios || []).filter(s => s.puerto && +s.puerto !== 8765);
      const resumen = Motor.hallazgo(`Inventario de ${d.equipo || 'este equipo'}`, 'Informativa', d.equipo || 'este equipo', 'Puente local',
        { desc: `${d.so || ''} ${d.version || ''}. ${svc.length} servicios a la escucha, ${(d.programas || []).length} programas instalados.${soSinSoporte(d.so) ? ' El sistema podría estar fuera de soporte.' : ''}`,
          evidencia: svc.map(s => `${s.puerto} ${s.proceso || ''}${s.direccion ? ' (' + s.direccion + ')' : ''}`).join(', ').slice(0, 1500),
          reco: 'Mantén el sistema y los programas al día; cierra los servicios que no uses.' });
      cont.innerHTML = `<h3>Este equipo: inventario leído</h3>${inventarioHtml(d)}
        ${revisar.length ? `<h4>Programas a revisar (${revisar.length})</h4><p class="nota">Estos programas <b>aparecen</b> en los catálogos, pero <b>no se ha confirmado por versión</b> que estén afectados. No son hallazgos confirmados y <b>no se agregan solos</b> al informe.</p>${revisar.slice(0, 40).map(h => `<div class="hall"><b>${esc(h.titulo)}</b><br><span class="men">${esc(h.evidencia || '')}</span></div>`).join('')}<p><button type="button" class="sec" id="pu-add-rev">Agregar los ${revisar.length} «por revisar» al anexo</button> <span id="pu-rev-msg" class="men"></span></p>` : '<p class="nota">Ningún programa coincidió con los catálogos. Eso no garantiza que el equipo sea seguro.</p>'}`;
      ofrece(cont.id, [resumen]);
      if (revisar.length) document.getElementById('pu-add-rev').addEventListener('click', e => { const r = agrega(revisar); e.target.disabled = true; document.getElementById('pu-rev-msg').textContent = r.n ? `${r.n} agregados al anexo (no cuentan en los totales).` : 'Ya estaban en la lista.'; });
    } catch (e) { di(cont.id, 'No se pudo leer el equipo', e instanceof Aviso ? e.message : 'Comprueba que la ventana de PowerShell siga abierta.'); }
  };
  const verRed = async (cont, obj, nivel) => {
    if (!obj) { di(cont.id, 'Escribe la red o IP', 'Pon la red (ej. 192.168.1.0/24) o una IP en el cuadro de arriba.'); return; }
    cont.innerHTML = `<p class="est">Buscando equipos en ${esc(obj)} (nivel ${esc(nivel)})… Esto puede tardar; una red /24 va equipo por equipo.</p>`;
    try {
      const d = await pide(`/red?obj=${encodeURIComponent(obj)}&nivel=${encodeURIComponent(nivel)}`);
      if (d.error) { di(cont.id, 'No se pudo escanear', d.error); return; }
      const eq = d.equipos || [];
      cont.innerHTML = `<h3>${eq.length} ${eq.length === 1 ? 'equipo encontrado' : 'equipos encontrados'} en ${esc(obj)}</h3>
        ${eq.length ? `<table class="stack"><thead><tr><th scope="col">IP</th><th scope="col">Nombre</th><th scope="col">Puertos abiertos</th></tr></thead><tbody>${eq.map(h => `<tr><td data-l="IP"><b>${esc(h.ip)}</b></td><td data-l="Nombre">${esc(h.nombre || '—')}</td><td data-l="Puertos">${(h.puertos || []).join(', ') || 'ninguno'}</td></tr>`).join('')}</tbody></table>` : '<p>Nadie respondió. Puede que estén apagados, que un firewall bloquee el descubrimiento o que no estés en esa red.</p>'}
        <p class="nota">${esc(d.nota || '')}</p>`;
      if (eq.length) {
        const hall = eq.filter(h => (h.puertos || []).length).map(h => Motor.hallazgo(`Equipo con puertos abiertos: ${h.ip}`, 'Informativa', h.ip, 'Puente local',
          { desc: `${h.nombre || ''} — puertos ${h.puertos.join(', ')}.`, evidencia: h.puertos.map(pt => `${pt}/tcp${Motor.RIESGO && Motor.RIESGO[pt] ? ' — ' + Motor.RIESGO[pt] : ''}`).join('\n'), reco: 'Cierra o protege los servicios que no deban estar expuestos.' }));
        if (hall.length) ofrece(cont.id, hall);
      }
    } catch (e) { di(cont.id, 'No se pudo escanear la red', e instanceof Aviso ? e.message : 'Comprueba que la ventana de PowerShell siga abierta.'); }
  };

  const nivel = () => document.querySelector('input[name=pu-nivel]:checked')?.value || 'suave';
  const sonda = () => {
    clearTimeout(timer);
    const estadoEl = document.getElementById('pu-estado'), accEl = document.getElementById('pu-acc');
    if (!estadoEl) return;
    fetch(base + '/estado', { headers: { 'X-Codigo': code }, cache: 'no-store', referrerPolicy: 'no-referrer' })
      .then(x => x.ok ? x.json() : Promise.reject())
      .then(() => { conectado = true; estadoEl.className = 'est si'; estadoEl.textContent = 'Puente conectado ✓ — ya puedes analizar.'; accEl.hidden = false; timer = setTimeout(sonda, 5000); })
      .catch(() => { conectado = false; estadoEl.className = 'est'; estadoEl.textContent = 'Esperando a que pegues el comando en PowerShell…'; accEl.hidden = true; timer = setTimeout(sonda, 2500); });
  };

  const render = async (cont) => {
    if (plantilla == null) { try { plantilla = await (await fetch('puente.ps1', { cache: 'no-store' })).text(); } catch { plantilla = ''; } }
    const valido = plantilla && plantilla.trimStart().startsWith('# Puente');
    const cmd = valido ? plantilla.replace(/__CODIGO__/g, code).replace(/__ORIGEN__/g, location.origin).replace(/__PUERTO__/g, '8765') : '';
    cont.innerHTML = `
      ${!valido ? '<p class="est">No pude cargar el comando. Si acabas de entrar, recarga la página (y vuelve a iniciar sesión si te lo pide).</p>' : ''}
      <h3>1) Pega este bloque en PowerShell (recomendado)</h3>
      <p>Abre PowerShell (botón derecho en el menú Inicio → «Terminal» o «Windows PowerShell»), pega esto y pulsa Enter. <b>No instala nada ni pide administrador.</b> Al cerrar la ventana, se acaba. Úsalo solo en lo tuyo o con autorización escrita del dueño.</p>
      <label class="radio"><input type="checkbox" id="pu-aut"><span>Es mío o tengo autorización por escrito</span></label>
      <textarea id="pu-cmd" readonly rows="4" style="width:100%;font-family:monospace;font-size:.8rem" onclick="this.select()">${esc(cmd || '(no disponible)')}</textarea>
      <p><button type="button" class="btn-pri" id="pu-copiar" ${valido ? 'disabled' : 'disabled'}>Copiar comando</button></p>
      <p id="pu-estado" class="est">Esperando a que pegues el comando en PowerShell…</p>
      <div id="pu-acc" hidden>
        <fieldset class="nivel"><legend>Nivel</legend>
          <label class="radio"><input type="radio" name="pu-nivel" value="minimo"><span>Mínimo — solo descubre equipos</span></label>
          <label class="radio"><input type="radio" name="pu-nivel" value="suave" checked><span>Suave — pocos puertos (recomendado)</span></label>
          <label class="radio"><input type="radio" name="pu-nivel" value="completo"><span>Completo — más puertos; sin Nmap no hay versión ni fallas por versión</span></label>
        </fieldset>
        <p><button type="button" class="btn-pri" id="pu-equipo">Analizar este equipo</button></p>
        <label for="pu-obj">Red o IP interna a analizar</label>
        <div class="fila"><input id="pu-obj" autocomplete="off" spellcheck="false" placeholder="192.168.1.0/24 o una IP"><button type="button" class="sec" id="pu-red">Analizar la red/IP</button></div>
      </div>
      <div id="pu-res" class="caja"></div>
      <h3>2) ¿Ya tienes un informe, o el equipo está bloqueado?</h3>
      <p>Súbelo (Nmap, Greenbone/OpenVAS, Nessus, Burp, ZAP…) y el portal lo desglosa por equipo y gravedad, y lo lleva a la matriz y al informe.</p>
      <p><a class="btn-pri" href="#importar">Subir un informe →</a></p>`;
    const aut = document.getElementById('pu-aut'), cop = document.getElementById('pu-copiar');
    if (valido) { aut.addEventListener('change', () => { cop.disabled = !aut.checked; });
      cop.addEventListener('click', async () => { try { await navigator.clipboard.writeText(cmd + '\n'); cop.textContent = 'Copiado ✓'; } catch { document.getElementById('pu-cmd').select(); cop.textContent = 'Selecciónalo y copia (Ctrl+C)'; } }); }
    document.getElementById('pu-equipo').addEventListener('click', () => verEquipo(document.getElementById('pu-res')));
    document.getElementById('pu-red').addEventListener('click', () => verRed(document.getElementById('pu-res'), document.getElementById('pu-obj').value.trim(), nivel()));
    sonda();
  };

  const panel = document.getElementById('pu-panel');
  if (panel) render(panel);
  window.panelInterno = (obj) => { location.hash = '#local'; setTimeout(() => { const o = document.getElementById('pu-obj'); if (o) { o.value = obj; } const pp = document.getElementById('pu-panel'); if (pp) pp.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 60); };
}
