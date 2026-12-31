// Hallazgos, herramientas e informe. Los datos del proyecto viven solo en localStorage de este navegador.
const ESTADOS = ['Por confirmar', 'Confirmado', 'Por revisar', 'Falso positivo', 'Corregido'];
const CAMPOS = [['cliente', 'Cliente o entidad', 1], ['autor', 'Autor', 1], ['perfil', 'Perfil del autor (opcional)', 1], ['contacto', 'Contacto del autor (opcional)', 1], ['autorizacion', 'Autorización (documento y fecha)', 1], ['fechas', 'Fechas de la prueba', 1], ['intro', 'Introducción', 4], ['objetivo', 'Objetivo del informe', 2], ['alcance', 'Alcance', 3], ['resumen', 'Resumen ejecutivo', 5], ['metodo', 'Metodología', 4], ['recomendaciones', 'Recomendaciones generales', 4], ['conclusiones', 'Conclusiones y próximos pasos', 4]];
const nuevoId = () => crypto.randomUUID();
// Los datos del autor se recuerdan para el siguiente proyecto, solo en este navegador
const DE_AUTOR = ['autor', 'perfil', 'contacto'];
const autorDe = (d, k) => d[k] ?? (guarda.lee('autor-' + k) || (k === 'autor' ? MARCA.nombre : ''));
const vacio = nombre => ({ id: nuevoId(), nombre, creado: new Date().toISOString(), datos: {}, hallazgos: [] });
let P;
{
  let g = null; try { g = JSON.parse(guarda.lee('proyectos')); } catch { /* primera vez */ }
  P = g?.lista?.length ? g : { actual: '', lista: [vacio('Mi primer proyecto')] };
  if (!P.lista.some(x => x.id === P.actual)) P.actual = P.lista[0].id;
}
const pro = () => P.lista.find(x => x.id === P.actual);
const aviso = t => { $('pr-aviso').innerHTML = t ? `<p><b>${esc(t)}</b></p>` : ''; };
function salva() { const ok = guarda.pon('proyectos', JSON.stringify(P)); if (!ok) aviso('Tu navegador no pudo guardar: puede estar lleno. Pulsa «Guardar copia» ahora para no perder el trabajo.'); return ok; }
const claseEstado = e => { const s = String(e || '').toLowerCase(); return /falso/.test(s) ? 'est-falso' : /revisar/.test(s) ? 'est-rev' : /confirmado|válid|valid/.test(s) ? 'est-conf' : /resuelt|corregid|cerrad/.test(s) ? 'est-ok' : 'est-pend'; };
window.claseEstado = claseEstado;
const orden = l => [...l].sort((a, b) => Motor.SEV.indexOf(a.sev) - Motor.SEV.indexOf(b.sev) || a.titulo.localeCompare(b.titulo));
const llave = h => `${h.origen}|${h.titulo}|${h.activo}`;
function agrega(l) {
  const p = pro(), ya = new Set(p.hallazgos.map(llave)); let n = 0; const ids = [];
  for (const h of l) if (!ya.has(llave(h))) { ya.add(llave(h)); const id = nuevoId(); p.hallazgos.push({ ...h, id, estado: h.estado || 'Por confirmar', fecha: new Date().toISOString() }); ids.push(id); n++; }
  const ok = salva(); pintaTodo(); return { n, ok, ids };
}
// Selector de proyecto, para elegir o crear a dónde van los hallazgos antes de agregarlos
function selectorProyecto(sugerido) {
  const wrap = document.createElement('div'); wrap.className = 'sel-proy';
  const pintar = () => {
    wrap.innerHTML = `<label>Guardando en el proyecto: <select class="sp-sel">${P.lista.map(x => `<option value="${esc(x.id)}"${x.id === P.actual ? ' selected' : ''}>${esc(x.nombre)}</option>`).join('')}<option value="__nuevo">＋ Nuevo proyecto…</option></select></label>`;
    wrap.querySelector('.sp-sel').addEventListener('change', e => {
      if (e.target.value === '__nuevo') {
        const n = (prompt('Nombre del nuevo proyecto (p. ej. el sitio o el cliente):', sugerido || '') || '').trim().slice(0, 80);
        if (n) { const p = vacio(n); P.lista.push(p); P.actual = p.id; salva(); pintaTodo(); }
        pintar();
      } else { P.actual = e.target.value; salva(); pintaTodo(); pintar(); }
    });
  };
  pintar(); return wrap;
}
// Agrega al resultado de cualquier herramienta los botones que lo llevan a la lista y al informe
function ofrece(caja, l) {
  if (!l?.length) return;
  const d = document.createElement('div'); d.className = 'acc-hall';
  d.append(selectorProyecto(l[0] && (String(l[0].activo || '').split(/[\s:/]/)[0] || '')));
  const bAdd = document.createElement('button'); bAdd.type = 'button'; bAdd.className = 'sec'; bAdd.textContent = l.length === 1 ? 'Agregar a mis hallazgos' : `Agregar ${l.length} a mis hallazgos`;
  const bInf = document.createElement('button'); bInf.type = 'button'; bInf.textContent = 'Generar informe';
  d.append(bAdd, bInf); $(caja).append(d);
  const hecho = (r, irInforme) => {
    if (!r.ok) { d.innerHTML = '<b>No se pudieron guardar: el navegador está lleno. Pulsa «Guardar copia» para no perder el trabajo.</b>'; return; }
    d.innerHTML = `<b>${r.n ? `${r.n} ${r.n === 1 ? 'hallazgo agregado' : 'hallazgos agregados'} a «${esc(pro().nombre)}»` : 'Ya estaban en la lista'}.</b> Están en tu lista, en la matriz y en el informe. `;
    const vI = document.createElement('a'); vI.href = '#informe'; vI.textContent = 'Ver informe';
    const vH = document.createElement('a'); vH.href = '#hallazgos'; vH.textContent = 'Ver hallazgos'; vH.className = 'sep';
    const vM = document.createElement('a'); vM.href = '#matriz'; vM.textContent = 'Ver matriz'; vM.className = 'sep';
    d.append(vI, vH, vM);
    if (r.ids.length) { const bU = document.createElement('button'); bU.type = 'button'; bU.className = 'sec sep'; bU.textContent = `Deshacer (quitar ${r.ids.length})`; bU.addEventListener('click', () => { const p = pro(); p.hallazgos = p.hallazgos.filter(x => !r.ids.includes(x.id)); salva(); pintaTodo(); d.innerHTML = '<b>Se quitaron los hallazgos que acababas de agregar.</b>'; }); d.append(bU); }
    if (irInforme) location.hash = 'informe';
  };
  bAdd.addEventListener('click', () => hecho(agrega(l), false));
  bInf.addEventListener('click', () => hecho(agrega(l), true));
}
const barra = l => { const c = Motor.SEV.map(s => l.filter(h => h.sev === s).length); return `<div class="barra" role="img" aria-label="${Motor.SEV.map((s, i) => `${s}: ${c[i]}`).join(', ')}">${c.map((n, i) => n ? `<i class="s${i}" style="flex:${n}"></i>` : '').join('')}</div><div class="cuentas">${Motor.SEV.map((s, i) => `<span><i class="s${i}"></i>${s}: ${c[i]}</span>`).join('')}</div>`; };
const refs = h => h.refs.map(r => /^https?:\/\//.test(r) ? `<a href="${esc(r)}" target="_blank" rel="noopener">${esc(r)}</a>` : /^CVE-/.test(r) ? enlaceCve(r) : /^CWE-\d+$/.test(r) ? `<a href="https://cwe.mitre.org/data/definitions/${r.slice(4)}.html" target="_blank" rel="noopener">${r}</a>` : esc(r)).join(', ');

let tope = 50;
const opc = (l, v) => l.map(x => `<option${x === v ? ' selected' : ''}>${esc(x)}</option>`).join('');
function pintaLista() {
  const q = sinAcento($('ha-q').value.trim()), s = $('ha-sev').value, e = $('ha-est').value, l = orden(pro().hallazgos.filter(h => (!s || h.sev === s) && (!e || h.estado === e) && (!q || sinAcento(`${h.titulo} ${h.activo} ${h.origen} ${h.refs.join(' ')}`).includes(q))));
  $('ha-lista').innerHTML = l.length ? l.slice(0, tope).map(h => `<details class="ha" data-id="${esc(h.id)}"><summary><span class="sv"><i class="s${Motor.SEV.indexOf(h.sev)}"></i>${esc(h.sev)}</span><b>${esc(h.titulo)}</b><span class="est ${claseEstado(h.estado)}">${esc(h.estado)}</span><small>${esc(h.activo)} · ${esc(h.origen)}</small></summary></details>`).join('') + `<div class="mas"><span>${Math.min(tope, l.length)} de ${l.length}</span>${l.length > tope ? '<button type="button" class="sec" id="ha-ver">Ver más</button>' : ''}</div>` : `<p>${pro().hallazgos.length ? 'Nada coincide con ese filtro.' : 'Aún no hay hallazgos. Empieza en <a href="#analizar">Analizar</a> o importa un archivo.'}</p>`;
  $('ha-ver')?.addEventListener('click', () => { tope += 50; pintaLista(); });
}
// El formulario se crea al abrir cada hallazgo
$('ha-lista').addEventListener('toggle', e => {
  const d = e.target; if (!d.open || d.querySelector('form')) return; const h = pro().hallazgos.find(x => x.id === d.dataset.id), i = 'h-' + h.id;
  const f = document.createElement('form'); f.className = 'form2';
  f.innerHTML = `<label class="todo" for="${i}t">Título<input id="${i}t" name="titulo" value="${esc(h.titulo)}"></label><label for="${i}s">Severidad<select id="${i}s" name="sev">${opc(Motor.SEV, h.sev)}</select></label><label for="${i}e">Estado<select id="${i}e" name="estado">${opc(ESTADOS, h.estado)}</select></label><label class="todo" for="${i}a">Dónde<input id="${i}a" name="activo" value="${esc(h.activo)}"></label>${[['desc', 'Descripción'], ['evidencia', 'Evidencia'], ['reco', 'Recomendación']].map(([k, t]) => `<label class="todo" for="${i}${k}">${t}<textarea id="${i}${k}" name="${k}" rows="3">${esc(h[k])}</textarea></label>`).join('')}<p class="todo">${h.refs.length ? 'Referencias: ' + refs(h) : ''}</p><div><button type="button" class="sec">Eliminar</button></div>`;
  f.addEventListener('submit', x => x.preventDefault());
  f.addEventListener('change', x => { h[x.target.name] = x.target.value; salva(); const m = d.querySelector('summary'); m.innerHTML = `<span class="sv"><i class="s${Motor.SEV.indexOf(h.sev)}"></i>${esc(h.sev)}</span><b>${esc(h.titulo)}</b><span class="est ${claseEstado(h.estado)}">${esc(h.estado)}</span><small>${esc(h.activo)} · ${esc(h.origen)}</small>`; pintaResumen(); pintaVista(); });
  f.querySelector('button').addEventListener('click', () => { const p = pro(); p.hallazgos = p.hallazgos.filter(x => x !== h); salva(); pintaTodo(); });
  d.append(f);
}, true);
let vistaPlan = false;
const esRevisar = h => h.estado === 'Por revisar' || /aviso[s]? lo mencionan/.test(h.titulo || '');
const activos = () => pro().hallazgos.filter(h => h.estado !== 'Falso positivo' && !esRevisar(h));
// Para el informe/matriz: además, solo los activos (equipos/sitios) que el usuario eligió incluir.
const baseActivo = a => { let s = String(a || '').trim().replace(/^https?:\/\//i, '').replace(/[\/?#].*$/, '').replace(/:\s.*$/, '').replace(/:\d+$/, '').toLowerCase(); return s || String(a || '').trim(); };
// Traducción a un título canónico en español (y descripción/recomendación para los más comunes),
// para que un mismo hallazgo de distintas herramientas (auto, ZAP, Nuclei) se vea igual y se pueda unir.
const TRAD = [
  [/content security policy|(^|\b)csp\b.*(not set|missing)|falta.*csp/i, 'Falta la cabecera de seguridad CSP', 'El sitio no envía la cabecera Content-Security-Policy, que limita de dónde se cargan scripts y recursos. Sin ella es más fácil que prospere un ataque de tipo XSS.', 'Define una cabecera Content-Security-Policy restrictiva y pruébala antes de aplicarla en producción.'],
  [/strict-transport-security|\bhsts\b/i, 'Falta la cabecera de seguridad HSTS', 'El sitio no envía Strict-Transport-Security, que obliga al navegador a usar siempre HTTPS. Sin ella es posible forzar una conexión insegura.', 'Agrega Strict-Transport-Security con un max-age adecuado una vez confirmado que todo va por HTTPS.'],
  [/x-content-type-options/i, 'Falta la cabecera de seguridad X-Content-Type-Options', 'Falta X-Content-Type-Options: nosniff; el navegador podría interpretar un archivo con un tipo distinto al declarado.', 'Agrega la cabecera X-Content-Type-Options: nosniff.'],
  [/x-frame-options|clickjack/i, 'Falta la cabecera de seguridad X-Frame-Options', 'Falta X-Frame-Options (o la directiva frame-ancestors). El sitio podría incrustarse en otra página para engañar al usuario (clickjacking).', 'Agrega X-Frame-Options: DENY o la directiva frame-ancestors en la CSP.'],
  [/referrer-policy/i, 'Falta la cabecera de seguridad Referrer-Policy', 'Falta Referrer-Policy; el navegador puede filtrar a otros sitios la dirección desde la que se navega.', 'Agrega una cabecera Referrer-Policy (por ejemplo strict-origin-when-cross-origin).'],
  [/permissions[- ]policy|feature[- ]policy/i, 'Falta la cabecera Permissions-Policy', 'Falta Permissions-Policy, que limita el acceso a cámara, micrófono, ubicación y otras funciones del navegador.', 'Agrega una cabecera Permissions-Policy que desactive lo que el sitio no use.'],
  [/http missing security headers|missing security header/i, 'Faltan cabeceras de seguridad HTTP', 'El sitio no envía una o varias cabeceras de seguridad recomendadas (CSP, HSTS, X-Content-Type-Options, etc.).', 'Agrega las cabeceras de seguridad que falten; revisa el detalle de cada una.'],
  [/cross-origin-embedder/i, 'Falta la cabecera Cross-Origin-Embedder-Policy (COEP)', 'Falta COEP, parte del aislamiento entre orígenes del navegador.', 'Agrega Cross-Origin-Embedder-Policy si el sitio necesita aislamiento entre orígenes.'],
  [/cross-origin-opener/i, 'Falta la cabecera Cross-Origin-Opener-Policy (COOP)', 'Falta COOP, que aísla la ventana del sitio de otras pestañas.', 'Agrega Cross-Origin-Opener-Policy: same-origin.'],
  [/cross-origin-resource/i, 'Falta la cabecera Cross-Origin-Resource-Policy (CORP)', 'Falta CORP, que controla qué otros orígenes pueden cargar los recursos del sitio.', 'Agrega Cross-Origin-Resource-Policy según corresponda.'],
  [/anti-csrf|csrf token|cross-site request forgery/i, 'Ausencia de tokens Anti-CSRF', 'En los formularios no se detectan tokens anti-CSRF. Un atacante podría hacer que la víctima envíe acciones sin querer.', 'Agrega tokens anti-CSRF por formulario y valídalos en el servidor.'],
  [/httponly/i, 'Cookie sin el atributo HttpOnly', 'Una cookie no tiene el atributo HttpOnly, por lo que un script podría leerla (útil para robar la sesión en un XSS).', 'Marca las cookies de sesión como HttpOnly.'],
  [/secure flag|without secure|cookie.*secure/i, 'Cookie sin el atributo Secure', 'Una cookie no tiene el atributo Secure, por lo que puede viajar por una conexión sin cifrar.', 'Marca las cookies como Secure para que solo viajen por HTTPS.'],
  [/samesite/i, 'Cookie sin el atributo SameSite', 'Una cookie no define SameSite, lo que facilita ataques entre sitios.', 'Define SameSite=Lax o Strict en las cookies.'],
  [/vulnerable js library|vulnerable javascript|outdated.*library|retire\.js/i, 'Librería JavaScript con vulnerabilidades conocidas', 'El sitio usa una versión de una librería de JavaScript con fallas públicas conocidas.', 'Actualiza la librería a una versión sin vulnerabilidades conocidas.'],
  [/dangerous js function/i, 'Uso de funciones JavaScript peligrosas', 'El código usa funciones de JavaScript que pueden facilitar un XSS si reciben datos no confiables.', 'Revisa el uso de esas funciones y escapa/valida los datos de entrada.'],
  [/suspicious comments|information disclosure.*comment/i, 'Comentarios internos expuestos en el código', 'El HTML/JS contiene comentarios que pueden revelar rutas, usuarios o notas internas.', 'Quita los comentarios sensibles del código que se sirve al público.'],
  [/x-powered-by|server leaks|server.*version|version.*disclosure/i, 'El servidor revela su versión', 'Las respuestas revelan el producto y la versión del servidor, lo que ayuda a buscar exploits concretos.', 'Oculta o reduce las cabeceras que revelan versiones (Server, X-Powered-By).'],
  [/cross[ -]?site scripting.*dom|dom[ -]?based.*xss/i, 'Cross-site scripting (XSS) basado en DOM', 'El código del navegador escribe en la página datos que el usuario controla, sin filtrarlos; permite ejecutar scripts en el navegador de la víctima.', 'Evita escribir datos del usuario en el DOM sin escaparlos; usa APIs seguras (textContent, no innerHTML) y una CSP.'],
  [/cross[ -]?site scripting.*reflect|reflected.*xss/i, 'Cross-site scripting (XSS) reflejado', 'El sitio devuelve en la respuesta datos que envía el usuario sin filtrarlos, lo que permite ejecutar scripts en el navegador de la víctima. Confirmado por la prueba activa.', 'Escapa y valida toda entrada del usuario antes de devolverla; aplica una Content-Security-Policy.'],
  [/cross[ -]?site scripting.*(persist|stored)|stored.*xss/i, 'Cross-site scripting (XSS) persistente', 'El sitio guarda datos del usuario sin filtrarlos y los muestra a otros usuarios, ejecutando scripts en sus navegadores. Confirmado por la prueba activa.', 'Escapa y valida la entrada al guardarla y al mostrarla; aplica una CSP.'],
  [/cross[ -]?site scripting/i, 'Cross-site scripting (XSS)', 'Se detectó inyección de scripts (XSS): el sitio incluye datos del usuario sin filtrarlos. Permite robar sesiones o manipular la página.', 'Escapa y valida toda entrada del usuario; aplica una Content-Security-Policy.'],
  [/proxy disclosure/i, 'El sitio revela un proxy o servidor intermedio', 'Las respuestas revelan que hay un proxy o balanceador delante; esa información ayuda a un atacante a mapear la infraestructura.', 'Oculta las cabeceras que revelan proxys o servidores intermedios (Via, X-Forwarded-*).'],
  [/cookie slack detector|cookie poisoning|loosely scoped cookie/i, 'Revisión de cookies (informativo)', 'ZAP revisó el comportamiento de las cookies del sitio. Es informativo.', ''],
  [/user agent fuzzer/i, 'Prueba con distintos navegadores (informativo)', 'ZAP repitió las peticiones cambiando el navegador declarado (User-Agent) para ver si el sitio responde distinto. Es informativo.', ''],
  [/timestamp disclosure/i, 'Marcas de tiempo expuestas (informativo)', 'Las respuestas incluyen marcas de tiempo; rara vez es un problema por sí solo.', ''],
  [/user controllable html element|potential xss/i, 'Posible XSS: atributo HTML controlable por el usuario', 'Un valor que controla el usuario llega a un atributo HTML; podría dar lugar a XSS. Es un indicio, no una confirmación.', 'Confírmalo con una prueba activa (nivel Completo) y escapa/valida la entrada.'],
  [/directory listing|index of|open directory/i, 'Listado de directorios abierto', 'El servidor muestra el contenido de una carpeta, exponiendo archivos que no deberían verse.', 'Desactiva el listado de directorios en el servidor web.'],
  [/cache-control|storable|cacheable|non-storable/i, 'Revisar directivas de caché', 'Conviene revisar las directivas de caché para que no se guarden respuestas con datos sensibles.', 'Ajusta Cache-Control en las respuestas con información sensible.'],
  [/modern web application/i, 'Aplicación web moderna (informativo)', 'ZAP detecta que es una aplicación moderna (mucho JavaScript). Es informativo.', ''],
  [/session management response/i, 'Gestión de sesión identificada (informativo)', 'Se identificó el mecanismo de sesión del sitio. Es informativo.', ''],
];
function canon(h) {
  const t = h.titulo || '';
  for (const [re, tit, desc, reco] of TRAD) if (re.test(t)) return { titulo: tit, desc: desc || h.desc, reco: reco || h.reco };
  return { titulo: t, desc: h.desc, reco: h.reco };
}
// Une hallazgos repetidos (mismo problema en el mismo equipo/sitio, visto por varias herramientas)
function consolida(l) {
  const m = new Map();
  for (const h of l) {
    const c = canon(h), host = baseActivo(h.activo), key = sinAcento(c.titulo.toLowerCase()) + '|' + host;
    const prev = m.get(key);
    if (!prev) { m.set(key, { ...h, titulo: c.titulo, desc: c.desc, reco: c.reco, activo: host, activoFull: h.activo, origen: h.origen, _orig: new Set([h.origen]), refs: [...(h.refs || [])], evidencia: h.evidencia || '' }); continue; }
    prev._orig.add(h.origen);
    if (String(h.activo || '').length > String(prev.activoFull || '').length) prev.activoFull = h.activo;
    if (Motor.SEV.indexOf(h.sev) < Motor.SEV.indexOf(prev.sev)) prev.sev = h.sev;
    if (!prev.desc && c.desc) prev.desc = c.desc;
    if (!prev.reco && c.reco) prev.reco = c.reco;
    for (const r of (h.refs || [])) if (!prev.refs.includes(r)) prev.refs.push(r);
    if (h.evidencia && !prev.evidencia.includes(h.evidencia)) prev.evidencia = (prev.evidencia ? prev.evidencia + '\n' : '') + h.evidencia;
  }
  return [...m.values()].map(h => ({ ...h, origen: [...h._orig].join(', '), refs: h.refs.slice(0, 20) }));
}
window.consolida = consolida;
// Para que cualquier herramienta (OSINT, etc.) mande hallazgos al proyecto actual.
window.agregaHallazgos = l => { const r = agrega(Array.isArray(l) ? l : [l]); return r; };
window.proyectoActual = () => { const p = pro(); return { nombre: p.nombre, id: p.id }; };
const incluido = h => { const sel = pro().datos.incluir; return !sel || !sel.length || sel.includes(baseActivo(h.activo)); };
const activosInforme = () => activos().filter(incluido);
function pintaResumen() {
  const l = activos(); const rev = pro().hallazgos.filter(esRevisar);
  $('ha-resumen').innerHTML = (l.length ? barra(l) : '') + (rev.length ? `<p class="nota">${rev.length} hallazgo${rev.length === 1 ? '' : 's'} «por revisar» (no confirmados, no cuentan en el informe). <button type="button" class="sec" id="ha-quitarev">Quitar los «por revisar»</button></p>` : '');
  if (rev.length) $('ha-quitarev').addEventListener('click', () => { const p = pro(); p.hallazgos = p.hallazgos.filter(h => !esRevisar(h)); salva(); pintaTodo(); });
  $('c-pro').innerHTML = `<strong class="num">${l.length}</strong><span>hallazgos en ${esc(pro().nombre)}</span>${mini(Motor.SEV.slice(0, 4), s => `<span>${s}</span><span>${l.filter(h => h.sev === s).length}</span>`)}`;
}
function pintaForm() {
  const d = pro().datos;
  const acts = [...new Set(activos().map(h => baseActivo(h.activo)).filter(Boolean))];
  const sel = d.incluir && d.incluir.length ? d.incluir : acts;
  const inc = acts.length > 1 ? `<fieldset class="incluir"><legend>¿Qué incluir en este informe?</legend><p class="nota">Marca solo los equipos o sitios que van en este informe. Así separas, por ejemplo, tu propio equipo del sitio del cliente.</p>${acts.map(a => `<label class="radio"><input type="checkbox" class="inc-act" value="${esc(a)}" ${sel.includes(a) ? 'checked' : ''}><span>${esc(a)}</span></label>`).join('')}</fieldset>` : '';
  $('f-in').innerHTML = inc + CAMPOS.map(([k, t, n]) => n === 1 ? `<label for="in-${k}">${t}<input id="in-${k}" name="${k}" value="${esc(DE_AUTOR.includes(k) ? autorDe(d, k) : d[k] || '')}"></label>` : `<label class="todo" for="in-${k}">${t}<textarea id="in-${k}" name="${k}" rows="${n}" placeholder="${['resumen', 'metodo', 'intro', 'objetivo', 'alcance'].includes(k) ? 'Ya viene con un texto base; si lo dejas vacío, se redacta solo con tus hallazgos' : ''}">${esc(d[k] || '')}</textarea></label>`).join('');
  $('f-in').querySelectorAll('.inc-act').forEach(c => c.addEventListener('change', () => {
    const marc = [...$('f-in').querySelectorAll('.inc-act:checked')].map(x => x.value);
    pro().datos.incluir = marc.length === acts.length ? [] : marc;
    salva();
    pintaVista();
  }));
}
function resumenAuto(l) {
  if (!l.length) return 'No hay hallazgos registrados.'; const c = s => l.filter(h => h.sev === s).length, top = orden(l).slice(0, 3).map(h => h.titulo);
  const urg = c('Crítica') + c('Alta');
  const pc = l.filter(h => h.estado === 'Por confirmar').length;
  return `Se registr${l.length === 1 ? 'ó' : 'aron'} ${l.length} ${l.length === 1 ? 'hallazgo' : 'hallazgos'}: ${Motor.SEV.map(s => [s, c(s)]).filter(x => x[1]).map(([s, n]) => `${n} de severidad ${s.toLowerCase()}`).join(', ')}. ${urg ? `Conviene atender primero ${urg} ${urg === 1 ? 'hallazgo' : 'hallazgos'} de severidad crítica o alta.` : 'No hay hallazgos de severidad crítica o alta.'} Los más importantes son: ${top.join('; ')}. ${pc ? `${pc} ${pc === 1 ? 'está' : 'están'} por confirmar.` : ''}`;
}
// Metodología: texto base siempre presente + lo que de verdad aportó hallazgos
function metodoAuto(l) {
  const base = 'La evaluación sigue un enfoque reconocido en la industria. Para aplicaciones web se usa la guía de pruebas OWASP (WSTG) y el OWASP Top 10 2021; la severidad se califica con CVSS 3.1 y la gestión se alinea con ISO/IEC 27001:2022, control A.8.8 (gestión de vulnerabilidades técnicas). El trabajo recorre las fases de reconocimiento, enumeración, identificación de vulnerabilidades, valoración de impacto y recomendación de remediación. Todas las pruebas son no destructivas y se ejecutan solo sobre los activos autorizados por escrito.';
  if (!l.length) return base;
  const o = [...new Set(l.map(h => h.origen))].sort(), n = l.filter(h => h.estado === 'Por confirmar').length;
  return `${base}\nEn este trabajo, los hallazgos provienen de: ${o.join(', ')}. La severidad es la que asignó cada herramienta, salvo los ajustes del autor y las fallas del catálogo de vulnerabilidades explotadas de CISA (KEV), que se marcan como críticas.${n ? ' Los hallazgos «Por confirmar» todavía requieren validación manual antes de reportarse al cliente.' : ''}`;
}
const introAuto = () => 'Este documento presenta los resultados de la evaluación de vulnerabilidades técnicas realizada sobre los activos definidos en el alcance. Su propósito es dar a conocer, de forma clara y accionable, las debilidades de seguridad identificadas, su nivel de riesgo y las acciones recomendadas para corregirlas, de modo que la organización pueda priorizar y reducir su exposición.';
const alcanceAuto = (l, aut) => { const act = activosEval(l); return `La evaluación se limita a los activos ${aut ? 'autorizados por escrito por el cliente' : 'dentro del alcance acordado con el responsable'}. ${act.length ? `En este trabajo se ${act.length === 1 ? 'evaluó 1 activo' : 'evaluaron ' + act.length + ' activos'}: ${act.join('; ')}.` : 'Los activos concretos se detallan en la sección de activos evaluados.'} Queda fuera del alcance cualquier sistema no autorizado, así como las pruebas destructivas, de denegación de servicio o de ingeniería social, salvo que se acuerden expresamente por escrito.${aut ? '' : ' (Nota: no se registró documento de autorización; complétalo en el campo «Autorización».)'}`; };
const INDICE = ['Introducción', 'Objetivo del informe', 'Alcance', 'Metodología', 'Activos evaluados', 'Resumen general de los resultados', 'Hallazgos', 'Detalle de los hallazgos', 'Recomendaciones generales', 'Conclusiones y próximos pasos', 'Límites'];
const objetivoAuto = () => 'Evaluar la seguridad de los activos dentro del alcance autorizado, identificar vulnerabilidades técnicas, valorar su severidad con CVSS 3.1 y recomendar su remediación.';
const activosEval = l => [...new Set(l.map(h => baseActivo(h.activo)).filter(Boolean))];
function recoAuto(l) {
  const u = orden(l.filter(h => h.sev === 'Crítica' || h.sev === 'Alta')), r = [...new Set(u.map(h => h.reco).filter(Boolean))];
  return (r.length ? r : [...new Set(l.map(h => h.reco).filter(Boolean))]).slice(0, 8);
}
function cuerpoInforme() {
  const p = pro(), d = p.datos, l = orden(consolida(activosInforme())), parr = s => String(s || '').split(/\n+/).filter(Boolean).map(x => `<p>${esc(x)}</p>`).join(''), bloque = (t, s) => s ? `<h2>${t}</h2>${parr(s)}` : '';
  const act = activosEval(l), orig = [...new Set(l.flatMap(h => h.origen.split(', ')))].sort();
  const imp = l.filter(h => h.sev !== 'Informativa'), inf = l.filter(h => h.sev === 'Informativa');
  const recom = d.recomendaciones ? parr(d.recomendaciones) : (recoAuto(l).length ? `<ul>${recoAuto(l).map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : '');
  return `<section class="portada"><p class="conf">CONFIDENCIAL</p><h1>Informe técnico de análisis de vulnerabilidades</h1><p class="sub">${esc(p.nombre)}</p><table class="caratula"><tbody>${[['Cliente o entidad', d.cliente], ['Preparado por', autorDe(d, 'autor')], ['Perfil', autorDe(d, 'perfil')], ['Contacto', autorDe(d, 'contacto')], ['Autorización', d.autorizacion], ['Fechas de la prueba', d.fechas], ['Fecha del informe', new Date().toLocaleDateString('es', { dateStyle: 'long' })], ['Clasificación', 'Confidencial — uso interno del cliente']].filter(x => x[1]).map(([a, b]) => `<tr><th scope="row">${a}</th><td>${esc(b)}</td></tr>`).join('')}</tbody></table><p class="aviso-conf">Este documento contiene información sensible sobre la seguridad del cliente. Su distribución está restringida a las personas autorizadas.</p></section>
<h2>Índice</h2><ol class="indice">${INDICE.map(s => `<li>${s}</li>`).join('')}</ol>
<h2>1. Introducción</h2>${parr(d.intro || introAuto())}
<h2>Resumen ejecutivo</h2>${parr(d.resumen || resumenAuto(l))}
<table><thead><tr>${Motor.SEV.map(s => `<th>${s}</th>`).join('')}</tr></thead><tbody><tr>${Motor.SEV.map(s => `<td>${l.filter(h => h.sev === s).length}</td>`).join('')}</tr></tbody></table>
<h2>2. Objetivo del informe</h2>${parr(d.objetivo || objetivoAuto())}
<h2>3. Alcance</h2>${parr(d.alcance || alcanceAuto(l, d.autorizacion))}
<h2>4. Metodología</h2>${parr(d.metodo || metodoAuto(l))}
${act.length ? `<h2>Escenario de pruebas y activos evaluados</h2><table><thead><tr><th>N.º</th><th>Activo evaluado</th></tr></thead><tbody>${act.map((a, i) => `<tr><td>${i + 1}</td><td>${esc(a)}</td></tr>`).join('')}</tbody></table>` : ''}
${l.length ? `<h2>Resumen general de los resultados</h2><p>Se ${l.length === 1 ? 'registró 1 hallazgo' : 'registraron ' + l.length + ' hallazgos'} en ${act.length} ${act.length === 1 ? 'activo' : 'activos'} (tras unir los hallazgos repetidos entre herramientas). Distribución por severidad y por fuente de identificación:</p>
<table><thead><tr><th>Fuente</th>${Motor.SEV.map(s => `<th>${s}</th>`).join('')}</tr></thead><tbody>${orig.map(o => `<tr><td>${esc(o)}</td>${Motor.SEV.map(s => `<td>${l.filter(h => h.origen === o && h.sev === s).length}</td>`).join('')}</tr>`).join('')}</tbody></table>` : ''}
${l.length ? `<h2>Hallazgos</h2><table><thead><tr><th>N.º</th><th>Hallazgo</th><th>Severidad</th><th>Estado</th></tr></thead><tbody>${l.map((h, i) => `<tr><td>${i + 1}</td><td>${esc(h.titulo)}<br>${esc(h.activo)}</td><td>${esc(h.sev)}</td><td>${esc(h.estado)}</td></tr>`).join('')}</tbody></table>
<h2>Detalle de los hallazgos</h2>${(imp.length ? imp : l).map((h, i) => `<h3>${i + 1}. ${esc(h.titulo)}</h3><p><b>Severidad:</b> ${esc(h.sev)}. <b>Estado:</b> ${esc(h.estado)}.<br><b>Dónde:</b> ${esc(h.activo)}<br><b>Origen:</b> ${esc(h.origen)}</p>${parr(h.desc)}${h.evidencia ? `<p><b>Evidencia</b></p><pre>${esc(h.evidencia)}</pre>` : ''}${h.reco ? `<p><b>Recomendación</b></p>${parr(h.reco)}` : ''}${h.refs.length ? `<p><b>Referencias:</b> ${refs(h)}</p>` : ''}`).join('')}
${imp.length && inf.length ? `<h2>Anexo: hallazgos informativos (${inf.length})</h2><p>Son observaciones de contexto, sin riesgo directo. Se resumen aquí para no restar peso a lo importante.</p><table><thead><tr><th>N.º</th><th>Hallazgo</th><th>Dónde</th><th>Origen</th></tr></thead><tbody>${inf.map((h, i) => `<tr><td>${i + 1}</td><td>${esc(h.titulo)}</td><td>${esc(h.activo)}</td><td>${esc(h.origen)}</td></tr>`).join('')}</tbody></table>` : ''}` : ''}
${recom ? `<h2>Recomendaciones generales</h2>${recom}` : ''}
${bloque('Conclusiones y próximos pasos', d.conclusiones)}
${(() => { const rev = orden(pro().hallazgos.filter(h => h.estado === 'Por revisar')); return rev.length ? `<h2>Anexo: hallazgos por revisar (no confirmados)</h2><p>Los siguientes elementos surgen de cruzar nombres de programas con los catálogos, pero <b>no se han confirmado por versión</b>. No se cuentan en los totales ni en el resumen ejecutivo. Verifícalos manualmente en NVD (comprobando si tu versión entra en el rango afectado) antes de reportarlos al cliente.</p><table><thead><tr><th>N.º</th><th>Elemento</th><th>Dónde</th><th>Avisos (CVE) a verificar</th></tr></thead><tbody>${rev.map((h, i) => `<tr><td>${i + 1}</td><td>${esc(h.titulo)}</td><td>${esc(h.activo)}</td><td>${esc(h.evidencia || '')}</td></tr>`).join('')}</tbody></table>` : ''; })()}
<h2>Límites</h2><p>Este informe refleja el estado de los sistemas en las fechas indicadas y dentro del alcance autorizado. La ausencia de un hallazgo no demuestra que no exista una falla.</p><p class="firma">${esc([autorDe(d, 'autor'), MARCA.linea].filter(Boolean).join(' · '))}</p>`;
}
// Matriz de vulnerabilidades (CSV, abre en Excel) con las columnas del registro técnico
const MATRIZ_COLS = ['ID', 'Fecha de identificación', 'Vector (Interno/Externo)', 'IP del servicio', 'Nombre del servicio o activo', 'URL del servicio', 'Aplicación', 'Número de puerto', 'Sistema operativo', 'Versión del SO', 'Nombre de la vulnerabilidad', 'Detalle de la vulnerabilidad', 'Remediación / solución', 'CVE (si aplica)', 'Referencias', 'Severidad (industria)', 'Valoración fabricante', 'Valoración propia', 'Estado de la vulnerabilidad', 'Fuente de identificación', 'Responsable de cierre', 'Plan de acción', 'Fecha de notificación', 'Fecha de remediación', 'Evidencia', 'Observación'];
const esPrivada = ip => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
function matrizCsv() {
  const l = orden(consolida(activosInforme())), q = s => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const filas = l.map((h, i) => {
    const af = h.activoFull || h.activo;
    const m = String(af).match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/), ip = m ? m[1] : '', puerto = (m && m[2]) ? m[2] : (String(af).match(/:(\d+)\b/) || [])[1] || '';
    const url = /^https?:\/\//i.test(af) ? af : '', cve = (h.refs || []).filter(r => /^CVE-\d/i.test(r)).join(' ');
    const vector = ip ? (esPrivada(ip) ? 'Interno' : 'Externo') : '';
    return [i + 1, (h.fecha || '').slice(0, 10), vector, ip, h.activo, url, '', puerto, '', '', h.titulo, h.desc, h.reco, cve, (h.refs || []).join(' '), h.sev, '', h.sev, h.estado, h.origen, '', '', '', '', String(h.evidencia || '').replace(/[\r\n]+/g, ' '), ''];
  });
  return '\ufeff' + [MATRIZ_COLS, ...filas].map(r => r.map(q).join(',')).join('\r\n');
}
function pintaVista() { if (!$('informe').hidden && !vistaPlan) $('in-vista').innerHTML = cuerpoInforme(); }
function pintaTodo() { $('pr-sel').innerHTML = P.lista.map(x => `<option value="${esc(x.id)}"${x.id === P.actual ? ' selected' : ''}>${esc(x.nombre)}</option>`).join(''); pintaResumen(); pintaLista(); pintaForm(); pintaVista(); }
const baja = (nombre, tipo, partes) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(partes, { type: tipo })); a.download = nombre; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000); };
const archivo = () => sinAcento(pro().nombre).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'proyecto';
const ESTILO_DOC = `body{font:11pt/1.5 Calibri,Arial,sans-serif;color:#111;max-width:800px;margin:auto;padding:24px}h1{font-size:24pt;border-top:4.5pt solid ${MARCA.color};padding-top:12pt}.firma{color:#4a5157;font-size:9pt;margin-top:24pt}h2{font-size:16pt;margin-top:22pt}h3{font-size:12.5pt;margin-top:16pt}table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:5px 8px;text-align:left;vertical-align:top}pre{white-space:pre-wrap;background:#f1f3f4;padding:8px;font-size:9pt}ul{margin:4px 0}.portada{text-align:center;padding:40pt 0 24pt;page-break-after:always}.portada h1{border:0;font-size:26pt;margin:18pt 0 6pt}.portada .conf{letter-spacing:3px;color:#9a1b56;font-weight:700;font-size:10pt}.portada .sub{font-size:15pt;color:#4a5157}.caratula{max-width:520px;margin:24pt auto;text-align:left}.aviso-conf{font-size:9pt;color:#4a5157;max-width:520px;margin:12pt auto}.indice{color:#111}.indice li{margin:3px 0}`;
const envoltura = (titulo, cuerpo, word) => `<!DOCTYPE html><html lang="es"${word ? ' xmlns:w="urn:schemas-microsoft-com:office:word"' : ''}><head><meta charset="utf-8"><title>${esc(titulo)}</title><style>${ESTILO_DOC}</style></head><body>${cuerpo}</body></html>`;
const documento = word => envoltura(pro().nombre, cuerpoInforme(), word);
// Plan de pruebas: 13 secciones alineadas con tu metodología (OWASP + CVSS 3.1 + ISO 27001) y el alcance
function cuerpoPlan() {
  const d = pro().datos, autor = autorDe(d, 'autor'), li = a => `<ul>${a.map(x => `<li>${x}</li>`).join('')}</ul>`, h2 = (n, t) => `<h2>${n}. ${t}</h2>`;
  return `<h1>Plan de pruebas de análisis de vulnerabilidades</h1><p><b>${esc(pro().nombre)}</b></p>
<table><tbody>${[['Cliente o entidad', d.cliente], ['Responsable', autor], ['Fechas previstas', d.fechas], ['Autorización', d.autorizacion], ['Fecha del plan', new Date().toLocaleDateString('es', { dateStyle: 'long' })]].filter(x => x[1]).map(([a, b]) => `<tr><th scope="row">${a}</th><td>${esc(b)}</td></tr>`).join('')}</tbody></table>
${h2(1, 'Introducción')}<p>Este plan define el alcance, la metodología y las reglas para la evaluación de vulnerabilidades técnicas de los activos acordados. Busca identificar debilidades de seguridad de forma controlada y no destructiva, y recomendar su remediación.</p>
${h2(2, 'Objetivos')}<h3>2.1 Objetivo general</h3><p>${esc(d.objetivo || objetivoAuto())}</p><h3>2.2 Objetivos específicos</h3>${li(['Identificar servicios, versiones y configuraciones expuestas.', 'Detectar y validar vulnerabilidades, descartando falsos positivos.', 'Valorar la severidad con CVSS 3.1 y priorizar la remediación.', 'Entregar evidencia y recomendaciones accionables.'])}
${h2(3, 'Alcance')}<h3>3.1 Sistemas incluidos</h3><p>${esc(d.alcance || 'Por definir con el cliente: dominios, IP, aplicaciones y rangos autorizados.')}</p><h3>3.2 Exclusiones</h3><p>Todo activo no listado queda fuera. No se realizan pruebas de denegación de servicio ni acciones destructivas.</p>
${h2(4, 'Marco de referencia')}${li(['OWASP Top 10 (2021) para clasificar las debilidades de aplicaciones web.', 'OWASP Web Security Testing Guide (WSTG) como guía de las fases de prueba.', 'ISO/IEC 27001:2022, control A.8.8 (gestión de vulnerabilidades técnicas) y relacionados.', 'CVSS 3.1 para calcular la severidad técnica de cada hallazgo.'])}
${h2(5, 'Metodología')}<h3>5.1 Tipos de prueba</h3><table><thead><tr><th>Tipo</th><th>Acceso</th><th>Descripción</th></tr></thead><tbody>
<tr><td>Caja negra (externa)</td><td>Sin conocimiento ni credenciales</td><td>Desde fuera, como un atacante sin acceso previo. Aplica a servicios publicados.</td></tr>
<tr><td>Caja gris (interna/autenticada)</td><td>Acceso parcial o cuenta de prueba</td><td>Desde la red o con un usuario válido, para evaluar control de acceso y segmentación.</td></tr>
<tr><td>Caja blanca</td><td>Acceso total</td><td>Con código, configuración y credenciales, para una revisión a fondo.</td></tr>
<tr><td>Revalidación</td><td>Según el hallazgo</td><td>Se repite la prueba tras la remediación para confirmar el cierre.</td></tr></tbody></table>
<h3>5.2 Fases de ejecución</h3>${li(['Planeación: acuerdo de alcance, ventana de pruebas y contactos técnicos.', 'Recopilación de información: servidores, servicios, puertos, versiones y componentes.', 'Análisis de vulnerabilidades: escaneo y revisión de configuraciones, métodos HTTP, cifrado y autenticación.', 'Validación manual y explotación controlada: confirmación de cada hallazgo, sin afectar la operación.', 'Análisis de resultados: valoración del impacto con CVSS 3.1 y clasificación.', 'Informe y registro: informe técnico, matriz de vulnerabilidades y recomendaciones.'])}
<h3>5.3 Herramientas</h3><p>Reconocimiento y validación con utilidades estándar (Nmap, utilidades web y de red). Los comandos concretos se arman en la sección Comandos del portal, según el tipo de prueba.</p>
${h2(6, 'Roles y responsabilidades')}${li([`${esc(autor || 'Analista')}: ejecución de las pruebas y elaboración de los entregables.`, 'Cliente: autorización, puntos de contacto y ventana de pruebas.', 'Responsables técnicos: remediación de los hallazgos asignados.'])}
${h2(7, 'Cronograma')}<p>${esc(d.fechas || 'Por acordar.')} Las fechas y la priorización de sistemas pendientes se ajustan con el cliente según criticidad y exposición.</p>
${h2(8, 'Entregables')}${li(['Plan de pruebas (este documento).', 'Informe técnico (metodología, activos, hallazgos, evidencia y recomendaciones).', 'Matriz de vulnerabilidades (registro con severidad, estado y remediación).'])}
${h2(9, 'Clasificación del riesgo y tiempos de remediación')}<table><thead><tr><th>Severidad</th><th>Guía de remediación</th></tr></thead><tbody><tr><td>Crítica</td><td>Inmediata</td></tr><tr><td>Alta</td><td>Corto plazo</td></tr><tr><td>Media</td><td>Mediano plazo</td></tr><tr><td>Baja</td><td>Según planificación</td></tr></tbody></table><p>La severidad se calcula con CVSS 3.1; los plazos se acuerdan con el cliente.</p>
${h2(10, 'Reglas de ejecución')}${li(['Solo activos autorizados por escrito.', 'Pruebas no destructivas: sin denegación de servicio ni borrado de datos.', 'Ventana de pruebas acordada y canal de contacto ante incidentes.', 'Confidencialidad de la información y las evidencias.'])}
${h2(11, 'Riesgos y supuestos')}${li(['Las pruebas pueden generar alertas en WAF, IDS o EDR del cliente.', 'Un firewall o WAF puede ocultar servicios o alterar resultados.', 'Se asume disponibilidad de los activos y los accesos acordados en la ventana.'])}
${h2(12, 'Indicadores y seguimiento')}${li(['Número de hallazgos por severidad.', 'Porcentaje de hallazgos remediados y revalidados.', 'Tiempo de remediación por severidad.'])}
${h2(13, 'Control de cambios')}<table><thead><tr><th>Versión</th><th>Fecha</th><th>Descripción</th><th>Autor</th></tr></thead><tbody><tr><td>1.0</td><td>${new Date().toLocaleDateString('es')}</td><td>Versión inicial</td><td>${esc(autor)}</td></tr></tbody></table>
<p class="firma">${esc([autor, MARCA.linea].filter(Boolean).join(' · '))}</p>`;
}

['ha-q', 'ha-sev', 'ha-est'].forEach(i => $(i).addEventListener('input', () => { tope = 50; pintaLista(); }));
$('ha-mas').addEventListener('click', () => { const h = { ...Motor.hallazgo('Hallazgo nuevo', 'Media', '', 'Manual'), id: nuevoId(), estado: 'Confirmado', fecha: new Date().toISOString() }; pro().hallazgos.push(h); salva(); $('ha-q').value = $('ha-sev').value = $('ha-est').value = ''; tope = 1e4; pintaTodo(); tope = 50; const d = document.querySelector(`.ha[data-id="${h.id}"]`); d.open = true; d.scrollIntoView({ block: 'center' }); });
$('pr-sel').addEventListener('input', () => { P.actual = $('pr-sel').value; salva(); aviso(''); pintaTodo(); });
$('pr-nuevo').addEventListener('click', () => { $('f-pr').hidden = !$('f-pr').hidden; $('pr-nombre').focus(); });
$('f-pr').addEventListener('submit', e => { e.preventDefault(); const n = $('pr-nombre').value.trim().slice(0, 80); if (!n) return; const p = vacio(n); P.lista.push(p); P.actual = p.id; salva(); $('pr-nombre').value = ''; $('f-pr').hidden = true; aviso(''); pintaTodo(); });
if ($('pr-ejemplo')) $('pr-ejemplo').addEventListener('click', async () => {
  const b = $('pr-ejemplo'); const ya = P.lista.find(x => x.ejemplo);
  if (ya) { P.actual = ya.id; salva(); pintaTodo(); aviso('Ya tenías el proyecto de ejemplo; lo abrí.'); return; }
  b.disabled = true; b.textContent = 'Cargando ejemplo…';
  try {
    const res = await fetch('data/ejemplo-ginandjuice.json?t=' + Date.now()); if (!res.ok) throw 0;
    const j = await res.json();
    const p = { ...vacio(j.nombre || 'Ejemplo'), ejemplo: true, datos: j.datos || {}, hallazgos: (j.hallazgos || []).map((h, i) => ({ ...h, id: 'ej' + i, estado: h.estado || 'Por confirmar' })) };
    P.lista.push(p); P.actual = p.id; salva(); pintaTodo();
    aviso('Proyecto de ejemplo cargado. Es un sitio de práctica (ginandjuice.shop); míralo en Hallazgos y abre el Informe. No se mezcla con tus proyectos y lo puedes borrar.');
  } catch { aviso('No pude cargar el ejemplo. Recarga la página (Ctrl+F5) e inténtalo otra vez.'); }
  finally { b.disabled = false; b.textContent = 'Ver un ejemplo (ginandjuice.shop)'; }
});
$('pr-copia').addEventListener('click', () => baja(`${archivo()}.json`, 'application/json', [JSON.stringify({ tipo: 'portal-proyecto', version: 1, proyecto: pro() })]));
$('pr-abre').addEventListener('change', async e => { const f = e.target.files[0]; e.target.value = ''; if (!f) return; try { const j = JSON.parse(await f.text()); if (j.tipo !== 'portal-proyecto' || !Array.isArray(j.proyecto?.hallazgos)) throw 0; const p = vacio(String(j.proyecto.nombre || 'Proyecto').slice(0, 80)), d = j.proyecto.datos || {};
  CAMPOS.forEach(([k]) => { if (typeof d[k] === 'string') p.datos[k] = d[k]; }); p.hallazgos = j.proyecto.hallazgos.map(h => ({ ...Motor.hallazgo(h.titulo, h.sev, h.activo, String(h.origen || 'Copia').slice(0, 60), { ...h, refs: Array.isArray(h.refs) ? h.refs : [] }), id: nuevoId(), estado: ESTADOS.includes(h.estado) ? h.estado : ESTADOS[0], fecha: String(h.fecha || '').slice(0, 30) }));
  P.lista.push(p); P.actual = p.id; if (salva()) aviso('Copia abierta.'); pintaTodo(); } catch { aviso('Ese archivo no es una copia de este portal.'); } });
let seguro = 0;
$('pr-borra').addEventListener('click', () => { const b = $('pr-borra'); if (Date.now() - seguro > 6000) { seguro = Date.now(); b.textContent = 'Pulsa otra vez para borrar'; setTimeout(() => { b.textContent = 'Borrar proyecto'; }, 6000); return; } seguro = 0; b.textContent = 'Borrar proyecto'; P.lista = P.lista.filter(x => x.id !== P.actual); if (!P.lista.length) P.lista.push(vacio('Mi primer proyecto')); P.actual = P.lista[0].id; salva(); aviso('Proyecto borrado.'); pintaTodo(); });
$('f-in').addEventListener('input', e => { pro().datos[e.target.name] = e.target.value; if (DE_AUTOR.includes(e.target.name)) guarda.pon('autor-' + e.target.name, e.target.value); salva(); pintaVista(); });
$('f-in').addEventListener('submit', e => e.preventDefault());
$('in-word').addEventListener('click', () => baja(`informe-${archivo()}.doc`, 'application/msword', ['\ufeff', documento(true)]));
$('in-html').addEventListener('click', () => baja(`informe-${archivo()}.html`, 'text/html', [documento(false)]));
$('in-pdf').addEventListener('click', () => { pintaVista(); print(); });
$('in-plan').addEventListener('click', () => baja(`plan-${archivo()}.doc`, 'application/msword', ['\ufeff', envoltura('Plan de pruebas - ' + pro().nombre, cuerpoPlan(), true)]));
$('in-csv').addEventListener('click', () => baja(`matriz-vulnerabilidades-${archivo()}.csv`, 'text/csv;charset=utf-8', [matrizCsv()]));
$('in-xlsx').addEventListener('click', () => { const a = t => { $('in-xlsx-aviso').textContent = t; }; a('Generando el Excel…'); window.descargaMatrizXlsx(m => a(m)); setTimeout(() => { if ($('in-xlsx-aviso').textContent === 'Generando el Excel…') a('Descarga iniciada. Revisa tu carpeta de descargas.'); }, 1500); });
$('in-plan-pdf').addEventListener('click', () => { vistaPlan = true; $('in-vista').innerHTML = cuerpoPlan(); print(); setTimeout(() => { vistaPlan = false; pintaVista(); }, 500); });
$('in-ver-informe').addEventListener('click', () => { vistaPlan = false; $('in-vista').innerHTML = cuerpoInforme(); $('in-vista').scrollIntoView({ behavior: 'smooth' }); });
$('in-ver-plan').addEventListener('click', () => { vistaPlan = true; $('in-vista').innerHTML = cuerpoPlan(); $('in-vista').scrollIntoView({ behavior: 'smooth' }); });
$('in-ver-matriz').addEventListener('click', () => { vistaPlan = true; $('in-vista').innerHTML = window.matrizPreviewHtml(); $('in-vista').scrollIntoView({ behavior: 'smooth' }); });
addEventListener('hashchange', pintaVista);
pintaTodo();

// ---------- Herramientas ----------
function muestraHallazgos(caja, titulo, l, nota = '') {
  $(caja).innerHTML = `<div><h3>${esc(titulo)}</h3>${nota ? `<p>${esc(nota)}</p>` : ''}${l.length ? barra(l) : ''}<div class="tb"></div></div>`;
  if (l.length) tabla($(caja).querySelector('.tb'), [['Severidad', h => esc(h.sev)], ['Hallazgo', h => `<b>${esc(h.titulo)}</b><br>${esc(h.activo)}${h.evidencia ? `<pre class="sal">${esc(h.evidencia.slice(0, 300))}</pre>` : ''}`], ['Qué hacer', h => esc(h.reco)]], orden(l), '', 20);
  ofrece(caja, l);
}
const lee = f => f.text(), MB = 1048576;
async function aLaVez(l, n, f) { const R = []; let i = 0; await Promise.all(Array.from({ length: Math.min(n, l.length) }, async () => { while (i < l.length) { const k = i++; R[k] = await f(l[k]).catch(() => null); } })); return R; }
async function osv(deps) {
  const R = []; let fallos = 0;
  for (let i = 0; i < deps.length; i += 500) { const g = deps.slice(i, i + 500), [s, r] = await pide('https://api.osv.dev/v1/querybatch', { method: 'POST', body: JSON.stringify({ queries: g.map(d => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }) }); if (s !== 200) throw Error('osv'); (r.results || []).forEach((x, k) => (x.vulns || []).forEach(v => R.push([g[k], v.id]))); }
  const ids = [...new Set(R.map(x => x[1]))].slice(0, 300), D = new Map((await aLaVez(ids, 8, async id => { const [s, v] = await pide(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`); if (s !== 200) throw 0; return [id, v]; })).filter(Boolean)); fallos = new Set(R.map(x => x[1])).size - D.size;
  const por = new Map(); R.forEach(([d, id]) => { if (D.has(id)) por.set(d, [...(por.get(d) || []), D.get(id)]); });
  return { l: [...por].map(([d, v]) => Motor.deOsv(d, v)), fallos };
}
async function revisaCodigo(archivos, notas = []) {
  if (!archivos.length) return di('res-co', 'No hay archivos de código para revisar', 'Elige una carpeta con código fuente.');
  const l = Motor.codigo(archivos), deps = Motor.dependencias(archivos); let libs = [];
  if (deps.length) { di('res-co', 'Buscando fallas en las librerías…', `${deps.length} librerías.`); try { const r = await osv(deps); libs = r.l; if (r.fallos) notas.push(`Faltó el detalle de ${r.fallos} fallas de librerías.`); } catch { notas.push('No se pudieron comprobar las librerías: OSV no respondió.'); } } else notas.push('No se encontró un archivo con versiones exactas de librerías, como package-lock.json o requirements.txt.');
  const t = [...l, ...libs]; muestraHallazgos('res-co', t.length ? `${t.length} ${t.length === 1 ? 'posible problema' : 'posibles problemas'}` : 'Sin coincidencias en esta revisión', t, `${archivos.length} archivos y ${deps.length} librerías revisados. ${notas.join(' ')}`);
}
async function deArchivos(e) {
  const F = [...e.target.files].map(f => ({ f, ruta: f.webkitRelativePath || f.name })); e.target.value = ''; const s = F.filter(x => Motor.sirve(x.ruta)), g = s.filter(x => x.f.size > (Motor.MANIF.test(x.ruta) ? 20 * MB : MB)), ok = s.filter(x => !g.includes(x)).slice(0, 5000);
  di('res-co', 'Revisando…', `${ok.length} archivos.`); const n = []; if (g.length) n.push(`Se omitieron ${g.length} archivos muy grandes.`); if (s.length - g.length > 5000) n.push('Solo se revisaron los primeros 5.000 archivos.');
  revisaCodigo((await aLaVez(ok, 20, async x => ({ ruta: x.ruta, texto: await lee(x.f) }))).filter(Boolean), n);
}
const PLANTILLA = (cmd, url) => `name: Seguridad
on: workflow_dispatch
permissions:
  contents: read
jobs:
  revisar:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7
      - name: Codigo estatico con Semgrep
        run: |
          mkdir -p resultados && chmod 777 resultados
          pipx run semgrep scan --config p/default --metrics off --sarif-output=resultados/semgrep.sarif || true
      - name: Iniciar la aplicacion
        env:
          INICIAR: ${JSON.stringify(cmd)}
        run: |
          nohup bash -c "$INICIAR" > /tmp/app.log 2>&1 &
          curl --silent --output /dev/null --retry 60 --retry-delay 2 --retry-all-errors "$URL" || { cat /tmp/app.log; exit 1; }
      - name: Prueba dinamica con ZAP
        run: |
          docker run --rm --network host -v "$PWD/resultados:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \\
            zap-baseline.py -t "$URL" -J zap.json -I
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: resultados
          path: resultados
          retention-days: 5
    env:
      URL: ${JSON.stringify(url)}
`;
function herramientas(explotadas, criticas = [], epss = {}, fabricantes = []) {
  const kev = new Set(explotadas.map(f => f.id));
  // Correlador: producto/servicio contra los feeds del portal, o librería contra OSV
  document.querySelectorAll('input[name=cor]').forEach(x => x.addEventListener('change', () => { const lib = document.querySelector('input[name=cor]:checked').value === 'lib'; $('cor-lib').hidden = !lib; $('cor-prod').hidden = lib; }));
  $('f-cor').addEventListener('submit', async e => {
    e.preventDefault();
    if (document.querySelector('input[name=cor]:checked').value === 'lib') {
      const eco = $('cor-eco').value, name = $('cor-l').value.trim(), ver = $('cor-lv').value.trim();
      if (!name || !ver) return di('res-cor', 'Escribe el nombre y la versión de la librería');
      di('res-cor', 'Consultando OSV…', `${name} ${ver}`);
      try { const r = await osv([{ ecosystem: eco, name, version: ver, ruta: `${name} ${ver}` }]);
        muestraHallazgos('res-cor', r.l.length ? `${name} ${ver}: ${r.l.length === 1 ? '1 librería con fallas' : 'fallas conocidas'}` : 'Sin fallas conocidas para esa versión en OSV', r.l, r.l.length ? '' : 'Prueba también con el correlador de producto. Que no aparezca no garantiza que sea segura.'); }
      catch { di('res-cor', 'OSV no respondió', 'Inténtalo de nuevo en un momento.'); }
    } else {
      const prod = $('cor-p').value.trim(), ver = $('cor-pv').value.trim();
      if (!prod) return di('res-cor', 'Escribe el producto o servicio');
      const r = Motor.correlaciona(prod, ver, { explotadas, criticas, epss, fabricantes });
      muestraHallazgos('res-cor', r.hallazgos.length ? `${r.hallazgos.length} ${r.hallazgos.length === 1 ? 'coincidencia' : 'coincidencias'} para «${prod}»` : 'Sin coincidencias en las fuentes del portal', r.hallazgos, r.nota);
    }
  });
  $('co-carpeta').addEventListener('change', deArchivos); $('co-archivos').addEventListener('change', deArchivos);
  $('f-co').addEventListener('submit', async e => {
    e.preventDefault(); const m = $('co-repo').value.trim().match(/^(?:https?:\/\/github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/); if (!m) return di('res-co', 'Escribe usuario/repositorio', 'Por ejemplo, el de tu propio proyecto.');
    di('res-co', 'Leyendo el repositorio…');
    try {
      const [s, a] = await pide(`https://api.github.com/repos/${m[1]}/${m[2]}/git/trees/HEAD?recursive=1`);
      if (s === 404) throw new Aviso('No existe o es privado. Para código privado, elige la carpeta en tu equipo.'); if (s === 403 || s === 429) throw new Aviso('GitHub limitó las consultas. Espera una hora o elige la carpeta en tu equipo.'); if (s !== 200) throw Error('gh');
      const T = a.tree.filter(x => x.type === 'blob' && Motor.sirve(x.path) && x.size < (Motor.MANIF.test(x.path) ? 5 * MB : MB / 2)), U = T.slice(0, 400), n = []; if (T.length > 400 || a.truncated) n.push('Es grande: solo se revisaron 400 archivos.');
      di('res-co', 'Revisando…', `${U.length} archivos.`);
      const F = (await aLaVez(U, 10, async x => { const r = await fetch(`https://raw.githubusercontent.com/${m[1]}/${m[2]}/HEAD/${x.path.split('/').map(encodeURIComponent).join('/')}`); if (!r.ok) throw 0; return { ruta: x.path, texto: await r.text() }; })).filter(Boolean); if (F.length < U.length) n.push(`No se pudieron leer ${U.length - F.length} archivos.`);
      await revisaCodigo(F, n);
    } catch (x) { di('res-co', 'No se pudo revisar', x instanceof Aviso ? x.message : SIN_RED); }
  });
  let yaml; const cargaYaml = () => yaml ||= new Promise((ok, mal) => { const s = document.createElement('script'); s.src = 'lib/js-yaml.min.js'; s.onload = ok; s.onerror = () => { yaml = null; mal(Error('yaml')); }; document.head.append(s); });
  const revisaApi = async t => { t = t.trim(); if (!t) return di('res-ap', 'Pega o elige una especificación');
    try { let d; try { d = JSON.parse(t); } catch { await cargaYaml(); d = jsyaml.load(t); } const r = Motor.api(d); muestraHallazgos('res-ap', r.hallazgos.length ? `${r.hallazgos.length} ${r.hallazgos.length === 1 ? 'punto' : 'puntos'} que revisar` : 'Sin problemas en el diseño', r.hallazgos, `${r.titulo}: ${r.total} operaciones.`); }
    catch (x) { di('res-ap', 'No se pudo leer', /OpenAPI/.test(x.message) ? x.message + '.' : 'Comprueba que el JSON o YAML esté completo.'); } };
  $('f-ap').addEventListener('submit', e => { e.preventDefault(); revisaApi($('ap-texto').value); });
  $('ap-archivo').addEventListener('change', async e => { const f = e.target.files[0]; e.target.value = ''; if (f) revisaApi(await lee(f)); });
  const muestraCorreo = r => {
    const chip = (n, v) => `<span class="chip ${v === 'pass' ? 'ok' : v ? 'mal' : 'nd'}">${n}: ${v ? esc(v) : 'n/d'}</span>`;
    $('res-correo').innerHTML = `<div><h3>${esc(r.resumen)}</h3><p class="meta">De: <b>${esc(r.de)}</b> · Asunto: ${esc(r.asunto)}${r.fecha && r.fecha !== '—' ? ' · ' + esc(r.fecha) : ''}</p><p class="chips">${chip('SPF', r.spf)} ${chip('DKIM', r.dkim)} ${chip('DMARC', r.dmarc)}</p>${r.hallazgos.length ? barra(r.hallazgos) : ''}<div class="tb"></div></div>`;
    if (r.hallazgos.length) tabla($('res-correo').querySelector('.tb'), [['Severidad', h => esc(h.sev)], ['Señal', h => `<b>${esc(h.titulo)}</b>${h.desc ? `<br>${esc(h.desc)}` : ''}${h.evidencia ? `<pre class="sal">${esc(h.evidencia.slice(0, 400))}</pre>` : ''}`], ['Qué hacer', h => esc(h.reco || '—')]], orden(r.hallazgos), '', 30);
    ofrece('res-correo', r.hallazgos);
  };
  const analizaCorreo = t => { if (!t.trim()) return di('res-correo', 'Pega la cabecera del correo', 'En Gmail: «Mostrar original». En Outlook: «Ver origen del mensaje».'); muestraCorreo(Motor.correo(t)); };
  $('f-correo').addEventListener('submit', e => { e.preventDefault(); analizaCorreo($('correo-txt').value); });
  $('co-eml').addEventListener('change', async e => { const f = e.target.files[0]; e.target.value = ''; if (f) { const t = await lee(f); $('correo-txt').value = t; analizaCorreo(t); } });
  const yml = () => { $('di-yml').textContent = PLANTILLA($('di-cmd').value.trim(), $('di-url').value.trim()); }; ['di-cmd', 'di-url'].forEach(i => $(i).addEventListener('input', yml)); yml();
  const copia = async (t, ok, mal) => { try { await navigator.clipboard.writeText(t); ok(); } catch { mal(); } };
  $('di-copia').addEventListener('click', () => copia($('di-yml').textContent, () => { $('di-copia').textContent = 'Copiada'; setTimeout(() => { $('di-copia').textContent = 'Copiar plantilla'; }, 2500); }, () => { $('di-copia').textContent = 'Selecciona el texto y cópialo'; }));
  const importa = async (F, caja) => {
    di(caja, 'Leyendo…'); const todo = [], n = [];
    for (const f of F) { try { if (f.size > 80 * MB) throw Error('Pesa más de 80 MB'); const t = await lee(f), r = Motor.importa(t); if (r.nmap) r.hallazgos = hallNmap(leeNmap(t, kev), kev); r.hallazgos.forEach(h => { if (h.refs.some(c => kev.has(c)) && h.sev !== 'Crítica') { h.sev = 'Crítica'; h.desc += ' Está en la lista de ataques confirmados de CISA.'; } }); todo.push(...r.hallazgos); n.push(`${f.name}: ${r.nombre}, ${r.hallazgos.length} hallazgos${r.equipos != null ? ` en ${r.equipos} equipos` : ''}.`); } catch (x) { n.push(`${f.name}: ${x.message}.`); } }
    muestraHallazgos(caja, todo.length ? `${todo.length} ${todo.length === 1 ? 'hallazgo leído' : 'hallazgos leídos'}` : 'No se encontraron hallazgos', todo, n.join(' '));
  };
  const carga = (id, caja) => $(id).addEventListener('change', e => { const F = [...e.target.files]; e.target.value = ''; if (F.length) importa(F, caja); });
  carga('im-archivo', 'res-im');
}
