// Hallazgos, herramientas e informe. Los datos del proyecto viven solo en localStorage de este navegador.
const ESTADOS = ['Por confirmar', 'Confirmado', 'Falso positivo', 'Corregido'];
const CAMPOS = [['cliente', 'Cliente o entidad', 1], ['autor', 'Autor', 1], ['perfil', 'Perfil del autor (opcional)', 1], ['contacto', 'Contacto del autor (opcional)', 1], ['autorizacion', 'Autorización (documento y fecha)', 1], ['fechas', 'Fechas de la prueba', 1], ['alcance', 'Alcance', 3], ['resumen', 'Resumen ejecutivo', 5], ['metodo', 'Metodología', 4], ['conclusiones', 'Conclusiones y próximos pasos', 4]];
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
const orden = l => [...l].sort((a, b) => Motor.SEV.indexOf(a.sev) - Motor.SEV.indexOf(b.sev) || a.titulo.localeCompare(b.titulo));
const llave = h => `${h.origen}|${h.titulo}|${h.activo}`;
function agrega(l) {
  const p = pro(), ya = new Set(p.hallazgos.map(llave)); let n = 0;
  for (const h of l) if (!ya.has(llave(h))) { ya.add(llave(h)); p.hallazgos.push({ ...h, id: nuevoId(), estado: 'Por confirmar', fecha: new Date().toISOString() }); n++; }
  const ok = salva(); pintaTodo(); return { n, ok };
}
// Agrega al resultado de cualquier herramienta el botón que lo lleva a la lista
function ofrece(caja, l) {
  if (!l?.length) return; const d = document.createElement('div'), b = document.createElement('button'); b.type = 'button'; b.textContent = l.length === 1 ? 'Agregar a mis hallazgos' : `Agregar ${l.length} a mis hallazgos`; d.append(b); $(caja).append(d);
  b.addEventListener('click', () => { const { n, ok } = agrega(l); d.innerHTML = `<b>${ok ? n ? `${n} agregados a «${esc(pro().nombre)}».` : 'Ya estaban en la lista.' : 'No se pudieron guardar: el navegador está lleno.'}</b> <a href="#hallazgos">Ver hallazgos</a>`; });
}
const barra = l => { const c = Motor.SEV.map(s => l.filter(h => h.sev === s).length); return `<div class="barra" role="img" aria-label="${Motor.SEV.map((s, i) => `${s}: ${c[i]}`).join(', ')}">${c.map((n, i) => n ? `<i class="s${i}" style="flex:${n}"></i>` : '').join('')}</div><div class="cuentas">${Motor.SEV.map((s, i) => `<span><i class="s${i}"></i>${s}: ${c[i]}</span>`).join('')}</div>`; };
const refs = h => h.refs.map(r => /^https?:\/\//.test(r) ? `<a href="${esc(r)}" target="_blank" rel="noopener">${esc(r)}</a>` : /^CVE-/.test(r) ? enlaceCve(r) : /^CWE-\d+$/.test(r) ? `<a href="https://cwe.mitre.org/data/definitions/${r.slice(4)}.html" target="_blank" rel="noopener">${r}</a>` : esc(r)).join(', ');

let tope = 50;
const opc = (l, v) => l.map(x => `<option${x === v ? ' selected' : ''}>${esc(x)}</option>`).join('');
function pintaLista() {
  const q = sinAcento($('ha-q').value.trim()), s = $('ha-sev').value, e = $('ha-est').value, l = orden(pro().hallazgos.filter(h => (!s || h.sev === s) && (!e || h.estado === e) && (!q || sinAcento(`${h.titulo} ${h.activo} ${h.origen} ${h.refs.join(' ')}`).includes(q))));
  $('ha-lista').innerHTML = l.length ? l.slice(0, tope).map(h => `<details class="ha" data-id="${esc(h.id)}"><summary><span class="sv"><i class="s${Motor.SEV.indexOf(h.sev)}"></i>${esc(h.sev)}</span><b>${esc(h.titulo)}</b><span>${esc(h.estado)}</span><small>${esc(h.activo)} · ${esc(h.origen)}</small></summary></details>`).join('') + `<div class="mas"><span>${Math.min(tope, l.length)} de ${l.length}</span>${l.length > tope ? '<button type="button" class="sec" id="ha-ver">Ver más</button>' : ''}</div>` : `<p>${pro().hallazgos.length ? 'Nada coincide con ese filtro.' : 'Aún no hay hallazgos. Empieza en <a href="#analizar">Analizar</a> o importa un archivo.'}</p>`;
  $('ha-ver')?.addEventListener('click', () => { tope += 50; pintaLista(); });
}
// El formulario se crea al abrir cada hallazgo
$('ha-lista').addEventListener('toggle', e => {
  const d = e.target; if (!d.open || d.querySelector('form')) return; const h = pro().hallazgos.find(x => x.id === d.dataset.id), i = 'h-' + h.id;
  const f = document.createElement('form'); f.className = 'form2';
  f.innerHTML = `<label class="todo" for="${i}t">Título<input id="${i}t" name="titulo" value="${esc(h.titulo)}"></label><label for="${i}s">Severidad<select id="${i}s" name="sev">${opc(Motor.SEV, h.sev)}</select></label><label for="${i}e">Estado<select id="${i}e" name="estado">${opc(ESTADOS, h.estado)}</select></label><label class="todo" for="${i}a">Dónde<input id="${i}a" name="activo" value="${esc(h.activo)}"></label>${[['desc', 'Descripción'], ['evidencia', 'Evidencia'], ['reco', 'Recomendación']].map(([k, t]) => `<label class="todo" for="${i}${k}">${t}<textarea id="${i}${k}" name="${k}" rows="3">${esc(h[k])}</textarea></label>`).join('')}<p class="todo">${h.refs.length ? 'Referencias: ' + refs(h) : ''}</p><div><button type="button" class="sec">Eliminar</button></div>`;
  f.addEventListener('submit', x => x.preventDefault());
  f.addEventListener('change', x => { h[x.target.name] = x.target.value; salva(); const m = d.querySelector('summary'); m.innerHTML = `<span class="sv"><i class="s${Motor.SEV.indexOf(h.sev)}"></i>${esc(h.sev)}</span><b>${esc(h.titulo)}</b><span>${esc(h.estado)}</span><small>${esc(h.activo)} · ${esc(h.origen)}</small>`; pintaResumen(); pintaVista(); });
  f.querySelector('button').addEventListener('click', () => { const p = pro(); p.hallazgos = p.hallazgos.filter(x => x !== h); salva(); pintaTodo(); });
  d.append(f);
}, true);
const activos = () => pro().hallazgos.filter(h => h.estado !== 'Falso positivo');
function pintaResumen() {
  const l = activos(); $('ha-resumen').innerHTML = l.length ? barra(l) : '';
  $('c-pro').innerHTML = `<strong class="num">${l.length}</strong><span>hallazgos en ${esc(pro().nombre)}</span>${mini(Motor.SEV.slice(0, 4), s => `<span>${s}</span><span>${l.filter(h => h.sev === s).length}</span>`)}`;
}
function pintaForm() {
  const d = pro().datos;
  $('f-in').innerHTML = CAMPOS.map(([k, t, n]) => n === 1 ? `<label for="in-${k}">${t}<input id="in-${k}" name="${k}" value="${esc(DE_AUTOR.includes(k) ? autorDe(d, k) : d[k] || '')}"></label>` : `<label class="todo" for="in-${k}">${t}<textarea id="in-${k}" name="${k}" rows="${n}" placeholder="${k === 'resumen' || k === 'metodo' ? 'Si lo dejas vacío, se redacta con los datos de tus hallazgos' : ''}">${esc(d[k] || '')}</textarea></label>`).join('');
}
function resumenAuto(l) {
  if (!l.length) return 'No hay hallazgos registrados.'; const c = s => l.filter(h => h.sev === s).length, top = orden(l).slice(0, 3).map(h => h.titulo);
  const urg = c('Crítica') + c('Alta');
  return `Se registraron ${l.length} hallazgos: ${Motor.SEV.map(s => [s, c(s)]).filter(x => x[1]).map(([s, n]) => `${n} de severidad ${s.toLowerCase()}`).join(', ')}. ${urg ? `Conviene atender primero los ${urg} de severidad crítica o alta.` : 'No hay hallazgos de severidad crítica o alta.'} Los más importantes son: ${top.join('; ')}. ${l.filter(h => h.estado === 'Por confirmar').length} están por confirmar.`;
}
// Solo nombra lo que de verdad aportó hallazgos
function metodoAuto(l) {
  if (!l.length) return ''; const o = [...new Set(l.map(h => h.origen))].sort(), n = l.filter(h => h.estado === 'Por confirmar').length;
  return `Los hallazgos provienen de: ${o.join(', ')}. La severidad es la que asignó cada herramienta, salvo los ajustes del autor y las fallas del catálogo de vulnerabilidades explotadas de CISA, que se marcan como críticas.${n ? ' Los hallazgos «Por confirmar» todavía requieren validación manual.' : ''}`;
}
function cuerpoInforme() {
  const p = pro(), d = p.datos, l = orden(activos()), parr = s => String(s || '').split(/\n+/).filter(Boolean).map(x => `<p>${esc(x)}</p>`).join(''), bloque = (t, s) => s ? `<h2>${t}</h2>${parr(s)}` : '';
  return `<h1>Informe de análisis de vulnerabilidades</h1><p><b>${esc(p.nombre)}</b></p><table><tbody>${[['Cliente o entidad', d.cliente], ['Autor', autorDe(d, 'autor')], ['Perfil', autorDe(d, 'perfil')], ['Contacto', autorDe(d, 'contacto')], ['Autorización', d.autorizacion], ['Fechas de la prueba', d.fechas], ['Fecha del informe', new Date().toLocaleDateString('es', { dateStyle: 'long' })]].filter(x => x[1]).map(([a, b]) => `<tr><th scope="row">${a}</th><td>${esc(b)}</td></tr>`).join('')}</tbody></table>
<h2>Resumen ejecutivo</h2>${parr(d.resumen || resumenAuto(l))}
<table><thead><tr>${Motor.SEV.map(s => `<th>${s}</th>`).join('')}</tr></thead><tbody><tr>${Motor.SEV.map(s => `<td>${l.filter(h => h.sev === s).length}</td>`).join('')}</tr></tbody></table>
${bloque('Alcance', d.alcance)}${bloque('Metodología', d.metodo || metodoAuto(l))}
${l.length ? `<h2>Lista de hallazgos</h2><table><thead><tr><th>N.º</th><th>Hallazgo</th><th>Severidad</th><th>Estado</th></tr></thead><tbody>${l.map((h, i) => `<tr><td>${i + 1}</td><td>${esc(h.titulo)}<br>${esc(h.activo)}</td><td>${esc(h.sev)}</td><td>${esc(h.estado)}</td></tr>`).join('')}</tbody></table>
<h2>Detalle</h2>${l.map((h, i) => `<h3>${i + 1}. ${esc(h.titulo)}</h3><p><b>Severidad:</b> ${esc(h.sev)}. <b>Estado:</b> ${esc(h.estado)}.<br><b>Dónde:</b> ${esc(h.activo)}<br><b>Origen:</b> ${esc(h.origen)}</p>${parr(h.desc)}${h.evidencia ? `<p><b>Evidencia</b></p><pre>${esc(h.evidencia)}</pre>` : ''}${h.reco ? `<p><b>Recomendación</b></p>${parr(h.reco)}` : ''}${h.refs.length ? `<p><b>Referencias:</b> ${refs(h)}</p>` : ''}`).join('')}` : ''}
${bloque('Conclusiones y próximos pasos', d.conclusiones)}<h2>Límites</h2><p>Este informe refleja el estado de los sistemas en las fechas indicadas y dentro del alcance autorizado. La ausencia de un hallazgo no demuestra que no exista una falla.</p><p class="firma">${esc([autorDe(d, 'autor'), MARCA.linea].filter(Boolean).join(' · '))}</p>`;
}
function pintaVista() { if (!$('informe').hidden) $('in-vista').innerHTML = cuerpoInforme(); }
function pintaTodo() { $('pr-sel').innerHTML = P.lista.map(x => `<option value="${esc(x.id)}"${x.id === P.actual ? ' selected' : ''}>${esc(x.nombre)}</option>`).join(''); pintaResumen(); pintaLista(); pintaForm(); pintaVista(); }
const baja = (nombre, tipo, partes) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(partes, { type: tipo })); a.download = nombre; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000); };
const archivo = () => sinAcento(pro().nombre).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'proyecto';
const documento = word => `<!DOCTYPE html><html lang="es"${word ? ' xmlns:w="urn:schemas-microsoft-com:office:word"' : ''}><head><meta charset="utf-8"><title>${esc(pro().nombre)}</title><style>body{font:11pt/1.5 Calibri,Arial,sans-serif;color:#111;max-width:800px;margin:auto;padding:24px}h1{font-size:24pt;border-top:4.5pt solid ${MARCA.color};padding-top:12pt}.firma{color:#4a5157;font-size:9pt;margin-top:24pt}h2{font-size:16pt;margin-top:22pt}h3{font-size:12.5pt;margin-top:16pt}table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:5px 8px;text-align:left;vertical-align:top}pre{white-space:pre-wrap;background:#f1f3f4;padding:8px;font-size:9pt}</style></head><body>${cuerpoInforme()}</body></html>`;

['ha-q', 'ha-sev', 'ha-est'].forEach(i => $(i).addEventListener('input', () => { tope = 50; pintaLista(); }));
$('ha-mas').addEventListener('click', () => { const h = { ...Motor.hallazgo('Hallazgo nuevo', 'Media', '', 'Manual'), id: nuevoId(), estado: 'Confirmado', fecha: new Date().toISOString() }; pro().hallazgos.push(h); salva(); $('ha-q').value = $('ha-sev').value = $('ha-est').value = ''; tope = 1e4; pintaTodo(); tope = 50; const d = document.querySelector(`.ha[data-id="${h.id}"]`); d.open = true; d.scrollIntoView({ block: 'center' }); });
$('pr-sel').addEventListener('input', () => { P.actual = $('pr-sel').value; salva(); aviso(''); pintaTodo(); });
$('pr-nuevo').addEventListener('click', () => { $('f-pr').hidden = !$('f-pr').hidden; $('pr-nombre').focus(); });
$('f-pr').addEventListener('submit', e => { e.preventDefault(); const n = $('pr-nombre').value.trim().slice(0, 80); if (!n) return; const p = vacio(n); P.lista.push(p); P.actual = p.id; salva(); $('pr-nombre').value = ''; $('f-pr').hidden = true; aviso(''); pintaTodo(); });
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
  const yml = () => { $('di-yml').textContent = PLANTILLA($('di-cmd').value.trim(), $('di-url').value.trim()); }; ['di-cmd', 'di-url'].forEach(i => $(i).addEventListener('input', yml)); yml();
  const copia = async (t, ok, mal) => { try { await navigator.clipboard.writeText(t); ok(); } catch { mal(); } };
  $('di-copia').addEventListener('click', () => copia($('di-yml').textContent, () => { $('di-copia').textContent = 'Copiada'; setTimeout(() => { $('di-copia').textContent = 'Copiar plantilla'; }, 2500); }, () => { $('di-copia').textContent = 'Selecciona el texto y cópialo'; }));
  const importa = async (F, caja) => {
    di(caja, 'Leyendo…'); const todo = [], n = [];
    for (const f of F) { try { if (f.size > 80 * MB) throw Error('Pesa más de 80 MB'); const t = await lee(f), r = Motor.importa(t); if (r.nmap) r.hallazgos = hallNmap(leeNmap(t, kev), kev); r.hallazgos.forEach(h => { if (h.refs.some(c => kev.has(c)) && h.sev !== 'Crítica') { h.sev = 'Crítica'; h.desc += ' Está en la lista de ataques confirmados de CISA.'; } }); todo.push(...r.hallazgos); n.push(`${f.name}: ${r.nombre}, ${r.hallazgos.length} hallazgos${r.equipos != null ? ` en ${r.equipos} equipos` : ''}.`); } catch (x) { n.push(`${f.name}: ${x.message}.`); } }
    muestraHallazgos(caja, todo.length ? `${todo.length} ${todo.length === 1 ? 'hallazgo leído' : 'hallazgos leídos'}` : 'No se encontraron hallazgos', todo, n.join(' '));
  };
  const carga = (id, caja) => $(id).addEventListener('change', e => { const F = [...e.target.files]; e.target.value = ''; if (F.length) importa(F, caja); });
  carga('im-archivo', 'res-im'); carga('ps-archivo', 'res-ps');
  let guion = ''; const pintaPs = () => { const r = $('ps-red').value.trim(), [ip, b = '32'] = r.split('/'); const ok = esIp(ip) && /^(2[4-9]|3[0-2])$/.test(b) && r.split('/').length < 3; if (guion) $('ps-ver').textContent = ok ? guion.replace("'192.168.1.0/24'", `'${r}'`) : guion; return ok; };
  fetch('scripts/red-local.ps1').then(r => r.ok ? r.text() : Promise.reject()).then(t => { guion = t.replace(/^\uFEFF/, ''); pintaPs(); }).catch(() => { $('ps-ver').textContent = 'No se pudo cargar. Recarga la página.'; });
  $('ps-red').addEventListener('input', pintaPs);
  $('f-ps').addEventListener('submit', e => { e.preventDefault(); const di2 = t => { $('ps-aviso').textContent = t; }; if (!pintaPs()) return di2('Escribe una IP o una red de /24 a /32, como 192.168.1.0/24.'); if (!$('ps-red-ok').checked) return di2('Marca la casilla si la red es tuya o tienes autorización.'); if (!guion) return di2('El script no se cargó. Recarga la página.'); copia($('ps-ver').textContent + '\n', () => di2('Script copiado. Pégalo en PowerShell.'), () => di2('Tu navegador no dejó copiar. Abre «Ver el script completo» y cópialo a mano.')); });
}
