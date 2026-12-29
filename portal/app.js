{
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

function validador(lista, analisis, repo) {
  const clave = u => { try { const x = new URL(u); return x.host + x.pathname.replace(/\/$/, '') + x.search; } catch { return u; } };
  const porUrl = new Map(lista.map(f => [clave(f.url), f])), porHost = new Map();
  for (const f of lista) try { const h = new URL(f.url).hostname; porHost.set(h, (porHost.get(h) || 0) + 1); } catch {}
  $('f-url').addEventListener('submit', e => {
    e.preventDefault();
    const crudo = reactiva($('url').value); let u;
    try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(crudo) ? crudo : 'http://' + crudo); if (!/^https?:$/.test(u.protocol) || !/[.\]]/.test(u.hostname)) throw 0; }
    catch { $('res').innerHTML = '<div><h2>Eso no parece una URL</h2>Escribe algo como https://ejemplo.com/acceso.</div>'; return; }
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
    $('res').innerHTML = `<div class="${mala ? 'mala' : ''}"><h2>${titulo}</h2><code>${esc(desactiva(u.href))}</code><p>${esc(texto)}</p>${s.length ? `<ul>${s.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}<div class="acc">${
      repoOk(repo) ? `<a href="https://github.com/${esc(repo)}/actions/workflows/analizar-url.yml" target="_blank" rel="noopener">Analizar en el sandbox</a>` : ''}<a href="https://urlscan.io/search/#${encodeURIComponent('page.domain:' + u.hostname)}" target="_blank" rel="noopener">Buscar el dominio en urlscan</a><a href="https://www.virustotal.com/gui/domain/${encodeURIComponent(u.hostname)}" target="_blank" rel="noopener">Ver el dominio en VirusTotal</a></div></div>`;
  });
  if (analisis.length) {
    const N = { maliciosa: 'Maliciosa', sospechosa: 'Sospechosa', sin_deteccion: 'Sin detección' };
    $('analisis').innerHTML = '<h2>Últimos análisis del sandbox</h2><div></div>';
    const enlace = (r, t) => r && /^https:\/\/(urlscan\.io|www\.virustotal\.com)\//.test(r.informe) ? `<a href="${esc(r.informe)}" target="_blank" rel="noopener">${t}</a> ` : '';
    tabla($('analisis').lastChild, [['URL', a => esc(desactiva(a.url))], ['Veredicto', a => `<span class="et ${a.veredicto === 'maliciosa' ? 'r' : ''}">${N[a.veredicto] || ''}</span>`],
      ['Fecha', a => esc(momento(a.fecha))], ['Informe', a => enlace(a.urlscan, 'urlscan') + enlace(a.virustotal, 'VirusTotal')]], analisis, '', 10);
  }
}

// Puertos que casi nunca deberían verse desde internet
const RIESGO = { 21: 'FTP, sin cifrado', 23: 'Telnet, sin cifrado', 135: 'RPC de Windows', 139: 'NetBIOS', 445: 'SMB, archivos de Windows', 1433: 'SQL Server', 1521: 'Oracle', 2375: 'Docker sin protección', 3306: 'MySQL', 3389: 'Escritorio remoto', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
const esIp = h => /^(\d{1,3}\.){3}\d{1,3}$/.test(h) && h.split('.').every(n => +n < 256);
const interna = ip => /^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^(22[4-9]|2[3-5]\d)\./.test(ip);
const pide = async (u, o) => { const r = await fetch(u, { ...o, signal: AbortSignal.timeout(45000), referrerPolicy: 'no-referrer' }); return [r.status, await r.json().catch(() => ({}))]; };

function revisor(explotadas) {
  const kev = new Set(explotadas.map(f => f.id)), caja = $('res-host');
  const di = (t, x = '') => { caja.innerHTML = `<div><h3>${esc(t)}</h3>${esc(x)}</div>`; };
  let turno = 0;
  $('f-host').addEventListener('submit', async e => {
    e.preventDefault();
    const mio = ++turno; let h;
    try { const c = reactiva($('host').value); h = new URL(/^https?:\/\//i.test(c) ? c : 'http://' + c).hostname.replace(/\.$/, ''); if (!esIp(h) && !/^([a-z0-9_-]+\.)+[a-z0-9-]{2,}$/.test(h)) throw 0; }
    catch { return di('Eso no parece un dominio ni una IP', 'Escribe algo como misitio.com o 203.0.113.10.'); }
    if (esIp(h) && interna(h)) return di('Esa IP es de una red interna', 'Desde la nube no se puede llegar a ella.');
    if (!$('permiso').checked) return di('Falta la autorización', 'Marca la casilla si el sistema es tuyo o tienes permiso para revisarlo.');
    di('Revisando ' + h + '…', 'Puede tardar hasta un minuto.');
    let ips = [h];
    if (!esIp(h)) {
      try { const [, d] = await pide(`https://dns.google/resolve?type=A&name=${encodeURIComponent(h)}`); ips = (d.Answer || []).filter(a => a.type === 1).map(a => a.data).filter(i => esIp(i) && !interna(i)).slice(0, 4); }
      catch { if (mio === turno) di('No se pudo hacer la revisión', 'Esta función necesita internet y solo funciona en la página publicada en GitHub, no en la vista previa.'); return; }
      if (!ips.length) { if (mio === turno) di('Ese dominio no tiene una IP pública (IPv4)', 'Revisa que esté bien escrito.'); return; }
    }
    const [web, ...hosts] = await Promise.all([
      esIp(h) ? null : pide(`https://observatory-api.mdn.mozilla.net/api/v2/scan?host=${encodeURIComponent(h)}`, { method: 'POST' }).then(r => r[1]).catch(() => ({ error: 'x' })),
      ...ips.map(ip => pide(`https://internetdb.shodan.io/${ip}`).then(([s, d]) => s === 200 ? { ...d, ip } : { ip, vacio: s === 404, fallo: s !== 404 }).catch(() => ({ ip, fallo: true })))]);
    if (mio !== turno) return;
    const cves = [...new Set(hosts.flatMap(x => x.vulns || []))], activas = cves.filter(c => kev.has(c));
    const abiertos = [...new Set(hosts.flatMap(x => x.ports || []))], expuestos = abiertos.filter(p => RIESGO[p]);
    const fallo = hosts.some(x => x.fallo);
    const titulo = activas.length ? 'Posibles fallas bajo ataque: revísalas hoy' : cves.length || expuestos.length || /^[C-F]/.test(web?.grade || '') ? 'Hay cosas que revisar' : fallo || (web && !web.grade) ? 'Revisión incompleta' : hosts.every(x => x.vacio) ? 'No hay datos de puertos para este sistema' : 'Sin problemas conocidos en esta revisión';
    const cve = c => `<a href="${nvd(c)}" target="_blank" rel="noopener">${esc(c)}</a>`;
    caja.innerHTML = `<div class="${activas.length ? 'peligro' : ''}"><h3>${titulo}</h3>
      ${activas.length ? `<p>En la lista de ataques confirmados: ${activas.map(cve).join(', ')}.</p>` : ''}
      ${hosts.map(x => `<h4>${esc(x.ip)}</h4>${x.fallo ? 'Shodan no respondió. Inténtalo más tarde.' : x.vacio ? 'Shodan no tiene datos de esta IP.' : `Puertos vistos: ${esc((x.ports || []).join(', ') || 'ninguno')}`}`).join('')}
      ${expuestos.length ? `<h4>Puertos que conviene cerrar o proteger</h4><ul>${expuestos.map(p => `<li>${esc(p)}: ${RIESGO[p]}</li>`).join('')}</ul>` : ''}
      ${cves.length ? `<h4>Fallas posibles (${cves.length})</h4>${cves.slice(0, 40).map(cve).join(', ')}${cves.length > 40 ? ' y más' : ''}. Shodan las deduce por la versión del programa: confírmalas antes de actuar.` : ''}
      ${web ? `<h4>Seguridad web</h4>${web.grade ? `Nota ${esc(web.grade)} (${esc(web.score)} puntos), ${esc(web.tests_failed)} de ${esc(web.tests_quantity)} pruebas falladas. ` : 'No se pudo calificar el sitio. '}<a href="https://developer.mozilla.org/en-US/observatory/analyze?host=${encodeURIComponent(h)}" target="_blank" rel="noopener">Ver el detalle en MDN</a>` : ''}
      <p style="margin:18px 0 0">Los puertos son los últimos que vio Shodan, no un escaneo en vivo. Si el sitio usa Cloudflare u otro CDN, corresponden a ese servicio.</p></div>`;
  });
}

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
Promise.all([trae('portal.json'), trae('lista_negra.json'), trae('analisis.json')]).then(([p, lista, analisis]) => {
  const k = p.explotadas, semana = k.filter(f => hace(f.alta) < 7).length;
  $('n7').textContent = semana;
  $('n7t').textContent = `${k.filter(f => hace(f.alta) < 30).length} en los últimos 30 días`;
  $('sello').textContent = `Actualizado: ${momento(p.actualizado)}. ${lista.length.toLocaleString('es')} URL en la lista negra.`;
  $('ultimas').innerHTML = k.slice(0, 5).map(f => `<a href="${nvd(f.id)}" target="_blank" rel="noopener"><b>${esc(f.marca)} ${esc(f.producto)}</b><span>${esc(f.id)}${f.ransomware ? ', usada en ransomware' : ''}</span><time>${fecha(f.alta)}</time></a>`).join('');
  graficas(k);
  // Posible día cero: entró en KEV a los pocos días de publicarse (o antes); el plazo está en scripts/actualizar.py
  const cero = f => p.fechas[f.id]?.publicada && (local(f.alta) - local(p.fechas[f.id].publicada)) / 864e5 <= p.dias_cero;
  const pk = () => { const q = sinAcento($('q-k').value.trim()), d = +$('d-k').value, r = $('r-k').checked;
    tabla($('t-k'), [
      ['Producto', f => `<details><summary><b>${esc(f.marca)} ${esc(f.producto)}</b></summary><p>${esc(f.resumen)}</p></details>${cero(f) ? '<span class="et r">Posible día cero</span>' : ''}${f.ransomware ? '<span class="et">Ransomware</span>' : ''}`],
      ['CVE', f => `<a class="fijo" href="${nvd(f.id)}" target="_blank" rel="noopener">${esc(f.id)}</a>`],
      ['Confirmada', f => `<span class="fijo">${fecha(f.alta)}</span>`],
      ['Probabilidad', f => pct(p.epss[f.id])]],
      k.filter(f => hace(f.alta) < d && (!r || f.ransomware) && (!q || sinAcento(`${f.id} ${f.marca} ${f.producto} ${f.nombre}`).includes(q))), 'Nada coincide con ese filtro. Prueba un periodo más largo.'); };
  ['q-k', 'd-k', 'r-k'].forEach(i => $(i).addEventListener('input', pk)); pk();
  const pc = () => { const q = sinAcento($('q-c').value.trim());
    tabla($('t-c'), [['CVE', f => `<a class="fijo" href="${nvd(f.id)}" target="_blank" rel="noopener">${esc(f.id)}</a>`], ['Resumen', f => esc(f.resumen)], ['CVSS', f => esc(f.cvss ?? 'sin dato')],
      ['Probabilidad', f => pct(p.epss[f.id])], ['Publicada', f => `<span class="fijo">${fecha(f.publicada)}</span>`]],
      p.criticas.filter(f => !q || sinAcento(f.id + ' ' + f.resumen).includes(q)), p.criticas.length ? 'Nada coincide con esa búsqueda.' : 'Todavía no hay datos de NVD. Aparecerán en la próxima actualización.', 15); };
  $('q-c').addEventListener('input', pc); pc();
  $('s-l').insertAdjacentHTML('beforeend', [...new Set(lista.map(f => f.fuente))].sort().map(s => `<option>${esc(s)}</option>`).join(''));
  const pl = () => { const q = sinAcento(reactiva($('q-l').value)), s = $('s-l').value;
    tabla($('t-l'), [['URL', f => esc(desactiva(f.url))], ['Tipo', f => `<span class="fijo">${esc(f.tipo)}</span>`], ['Fuente', f => `<span class="fijo">${esc(f.fuente)}</span>`], ['Vista', f => `<span class="fijo">${fecha(f.vista)}</span>`]],
      lista.filter(f => (!s || f.fuente === s) && (!q || sinAcento(f.url).includes(q))), 'Nada coincide. No aparecer aquí no significa que sea segura.'); };
  ['q-l', 's-l'].forEach(i => $(i).addEventListener('input', pl)); pl();
  const E = { ok: 'Funciona', error: 'No respondió', sin_clave: 'Falta la clave gratuita' };
  tabla($('t-f'), [['Fuente', f => esc(f[0])], ['Estado', f => E[f[1].estado] || ''], ['Última lectura', f => esc(momento(f[1].ultima))]], Object.entries(p.fuentes), '');
  validador(lista, analisis, p.repo);
  revisor(k);
}).catch(e => { console.error(e); $('sello').textContent = 'No se pudieron cargar los datos. Recarga la página.'; });
}
