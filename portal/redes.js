// Cuentas falsas en redes: puntúa lo que la persona ve en un perfil y explica por qué.
// No entra a las redes, no extrae perfiles y no envía nada: todo se calcula en este navegador.
const Redes = (() => {
  const PESO = { fuerte: 3, media: 2, debil: 1 };
  const plano = s => String(s ?? '').normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  // Letras de otros alfabetos y números que se usan para imitar un nombre
  const PARECIDAS = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ѕ': 's', 'ο': 'o', 'α': 'a', 'ı': 'i', 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', i: 'l' };
  const esqueleto = s => [...plano(s)].map(c => PARECIDAS[c] ?? c).join('').replace(/[^a-z0-9]/g, '').replace(/rn/g, 'm').replace(/vv/g, 'w');
  const letras = s => plano(s).replace(/[^\p{L}\p{N}]/gu, '');

  // «12,5 mil», «1.234», «3.4K», «2 M», «1,2 millones» → número. Vacío o ilegible → null
  function numero(t) {
    const m = plano(t).trim().match(/^(\d[\d.,\s]*)\s*(k|mil|m|mill\.?|millon|millones|mm)?$/); if (!m) return null;
    let n = m[1].replace(/\s/g, ''); const u = m[2];
    // Con sufijo, el separador es decimal salvo que separe grupos de tres («1.234 mil»)
    if (/^\d{1,3}([.,]\d{3})+$/.test(n)) n = n.replace(/[.,]/g, '');
    else if (u) n = n.replace(',', '.');
    else if (!/^\d+$/.test(n)) return null;
    const v = Number(n) * (!u ? 1 : u === 'k' || u === 'mil' ? 1e3 : 1e6);
    return Number.isFinite(v) ? Math.round(v) : null;
  }

  // Acepta @usuario o la dirección del perfil
  const SITIOS = [[/(^|\.)instagram\.com$/, 'Instagram'], [/(^|\.)(facebook|fb)\.com$/, 'Facebook'], [/(^|\.)tiktok\.com$/, 'TikTok'], [/(^|\.)(x|twitter)\.com$/, 'X'], [/(^|\.)threads\.(net|com)$/, 'Threads'], [/(^|\.)youtube\.com$/, 'YouTube'], [/(^|\.)linkedin\.com$/, 'LinkedIn']];
  function perfil(t) {
    const s = String(t || '').trim();
    if (/[/]/.test(s)) try {
      const u = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s), red = SITIOS.find(([r]) => r.test(u.hostname))?.[1];
      if (red) { const p = u.pathname.split('/').filter(Boolean); return { red, usuario: u.searchParams.get('id') || decodeURIComponent((red === 'LinkedIn' ? p[1] : p[0]) || '').replace(/^@/, '') }; }
    } catch { /* no es una dirección */ }
    return { red: '', usuario: s.replace(/^@/, '') };
  }

  // Direcciones escritas en un texto, también sin https:// y desactivadas (hxxp, [.])
  function enlaces(t) {
    const s = String(t || '').replace(/hxxp/gi, 'http').replace(/\[\.\]|\(\.\)/g, '.').replace(/\S+@\S+\.\S+/g, m => /^https?:/i.test(m) ? m : ' ');
    const l = s.match(/https?:\/\/[^\s<>"']+|(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|net|org|co|me|ly|io|info|app|shop|xyz|top|site|online|store|link|ee|gl|gd|cc|club|vip|live|click|icu|dev|bio|es|mx|ar|pe|cl|ec|ve)(?:\/[^\s<>"']*)?(?![\w.-]*@)(?![\w-])/gi) || [];
    const v = new Map();
    for (const x of l) try { const u = new URL((/^https?:/i.test(x) ? x : 'http://' + x).replace(/[.,;:!?)\]]+$/, '')); v.set(u.href, x.replace(/[.,;:!?)\]]+$/, '')); } catch { /* ilegible */ }
    return [...v].map(([url, crudo]) => ({ url, crudo })).slice(0, 30);
  }

  function distancia(a, b) {
    let f = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) { const g = [i]; for (let j = 1; j <= b.length; j++) g[j] = Math.min(f[j] + 1, g[j - 1] + 1, f[j - 1] + (a[i - 1] !== b[j - 1])); f = g; }
    return f[b.length];
  }
  const GANCHO = /(soporte|support|ayuda|help|servicio|atencion|cliente|premio|sorteo|ganador|promo|oferta|verifica|segur|recupera|bonus|regalo|giveaway|inversion|trading)/;

  function analiza(d, { marcas = [] } = {}) {
    const S = [], favor = [], add = (tipo, fuerza, titulo, detalle) => S.push({ tipo, fuerza, titulo, detalle });
    const u = String(d.usuario || '').trim().replace(/^@/, ''), bio = plano(d.bio), se = d.seguidores, si = d.seguidos, pu = d.publicaciones;
    const nueva = d.edad === 'mes' || d.edad === 'semestre', fmt = n => n.toLocaleString('es');

    // Suplantación
    const of = String(d.oficial || '').trim().replace(/^@/, '');
    let copia = false;
    if (of && u) {
      const a = esqueleto(u), b = esqueleto(of);
      if (plano(u) === plano(of)) favor.push('El usuario es idéntico al oficial que escribiste. Confirma que estás en la misma red.');
      else if (b.length >= 3 && a === b) { copia = true; add('Suplantación', 'fuerte', 'El usuario imita al oficial con caracteres parecidos', `@${u} se lee casi igual que @${of}.`); }
      else if (b.length >= 5 && distancia(a, b) <= (b.length >= 9 ? 2 : 1)) { copia = true; add('Suplantación', 'fuerte', 'El usuario cambia muy pocas letras del oficial', `@${u} frente a @${of}.`); }
      else if (b.length >= 4 && a.includes(b)) { copia = true; const g = GANCHO.test(letras(u).replace(letras(of), '')); add('Suplantación', g ? 'fuerte' : 'media', 'El usuario contiene el nombre oficial con algo añadido', `@${u} contiene @${of}.${g ? ' Lo añadido suena a soporte, premios o promociones.' : ' También puede ser una sede, un club de fans o una parodia.'}`); }
    }
    const nom = letras(d.nombre), nof = letras(d.nombreOficial);
    if (nof.length >= 4 && nom && plano(u) !== plano(of) && (nom === nof || nom.includes(nof))) add('Suplantación', copia ? 'debil' : 'media', 'Usa el nombre de la persona o entidad desde otra cuenta', `Se muestra como «${d.nombre}». Puede ser un homónimo o una segunda cuenta real.`);
    if (!of && u) { const m = marcas.find(x => letras(u).includes(x)); if (m && GANCHO.test(letras(u).replace(m, ''))) add('Suplantación', 'media', `Usa «${m}» junto a una palabra de soporte o premios`, 'Compara con la cuenta que aparece en la página oficial de esa marca.'); }

    // Cuenta y actividad
    if (d.edad === 'mes') add('Cuenta', 'media', 'Cuenta creada hace menos de un mes', 'Toda cuenta real también fue nueva alguna vez: pesa solo junto a otras señales.');
    else if (d.edad === 'semestre') add('Cuenta', 'debil', 'Cuenta creada hace menos de seis meses', 'Por sí sola no indica nada.');
    if (nueva && se >= 10000) add('Automatización', 'media', 'Muchos seguidores para una cuenta tan nueva', `${fmt(se)} seguidores en pocos meses. Pueden ser comprados, o una publicación que se hizo viral.`);
    if (se != null && si >= 1000 && se < si / 10) add('Automatización', 'media', 'Sigue a muchísimas cuentas y casi nadie la sigue', `Sigue a ${fmt(si)} y tiene ${fmt(se)} ${se === 1 ? 'seguidor' : 'seguidores'}. Es habitual en cuentas que siguen en masa.`);
    if (pu === 0) add('Cuenta', 'debil', 'No tiene publicaciones', 'Mucha gente real solo mira.');
    if (pu != null && pu <= 5 && se >= 10000) add('Automatización', 'media', 'Muchos seguidores y casi ninguna publicación', `${fmt(se)} seguidores con ${pu} ${pu === 1 ? 'publicación' : 'publicaciones'}. Puede ser una cuenta comprada o que borró su contenido.`);
    if (/\d{5,}$/.test(u)) add('Cuenta', 'debil', 'El usuario termina en muchos números', 'Es típico de nombres generados, aunque las redes también los sugieren a personas reales.');
    if (d.foto === 'sin') add('Cuenta', 'debil', 'No tiene foto de perfil', '');
    if (d.foto === 'ajena') add('Suplantación', 'media', 'La foto parece de otra persona o de catálogo', 'Lo marcaste tú: el portal no revisa la imagen.');

    // Comportamiento marcado por la persona
    const C = d.conductas || [];
    if (C.includes('pide')) add('Engaño', 'fuerte', 'Pide dinero, claves o códigos', 'Ninguna entidad seria pide códigos ni claves por mensaje.');
    if (C.includes('gancho')) add('Engaño', 'media', 'Ofrece premios, inversiones o soporte sin que lo pidieras', '');
    if (C.includes('repite')) add('Automatización', 'media', 'Repite el mismo comentario o enlace en muchos sitios', '');
    if (C.includes('rafaga')) add('Automatización', 'media', 'Publicó casi todo en pocos días o a un ritmo imposible', '');
    if (C.includes('nombres')) add('Cuenta', 'media', 'Cambió de nombre de usuario varias veces', 'Pasa en cuentas compradas o recicladas, y también en cambios de marca.');
    if (C.includes('genericos')) add('Automatización', 'debil', 'Sus comentarios son genéricos o de cuentas parecidas', '');

    // Biografía
    if (/(duplica|multiplica|gana(r)? (dinero|plata)|ingresos? (extra|pasiv)|rentabilidad|ganancias? (diaria|garantizada|segura)|forex|cripto|crypto|bitcoin|\bbtc\b|prestamos? (rapido|inmediato|sin))/.test(bio)) add('Engaño', 'media', 'La biografía promete dinero fácil, préstamos o inversiones', 'También hay negocios legales de este tipo: comprueba si están autorizados.');
    if (/(wa\.me|api\.whatsapp|chat\.whatsapp|t\.me\/|whats?app|telegram)/.test(bio + ' ' + plano((d.enlaces || []).map(e => e.url).join(' ')))) add('Engaño', 'debil', 'Lleva la conversación a WhatsApp o Telegram', 'Muchos negocios reales lo hacen; importa si además pide dinero o datos.');

    // Enlaces, ya revisados con la lista negra y las señales del probador de URL
    for (const e of d.enlaces || []) {
      if (e.lista) add('Enlaces', 'fuerte', 'Comparte un enlace que está en la lista negra', `${e.ver}. ${e.lista}`);
      else if (e.mismoSitio) add('Enlaces', 'media', 'Comparte un sitio con otras direcciones en la lista negra', `${e.ver}`);
      const s = (e.senales || []).filter(x => !x.startsWith('No usa cifrado'));
      if (s.length) add('Enlaces', s.some(x => /^(Menciona|Lleva texto|El dominio tiene|Usa una dirección IP|Descarga)/.test(x)) ? 'media' : 'debil', 'Enlace con señales de engaño', `${e.ver}: ${s.join(' ')}`);
    }

    if (d.edad === 'viejo') favor.push('Tiene más de tres años. Ayuda, aunque hay cuentas antiguas robadas o vendidas.');
    if (d.verificada) favor.push('Tiene insignia de verificación. Ayuda, pero en varias redes se obtiene pagando.');
    const limpios = (d.enlaces || []).filter(e => !e.lista && !e.mismoSitio && !(e.senales || []).some(x => !x.startsWith('No usa cifrado'))).length;
    if (limpios) favor.push(d.sinLista ? `${limpios === 1 ? 'Un enlace no muestra' : `${limpios} enlaces no muestran`} señales de engaño.` : `${limpios === 1 ? 'Un enlace no está' : `${limpios} enlaces no están`} en la lista negra ni ${limpios === 1 ? 'muestra' : 'muestran'} señales de engaño.`);

    const datos = [d.edad, se != null, si != null, pu != null, d.foto, d.bio, d.enlaces?.length, of || nof, C.length].filter(Boolean).length;
    const total = S.reduce((n, s) => n + PESO[s.fuerza], 0), fuertes = S.filter(s => s.fuerza === 'fuerte').length, medias = S.filter(s => s.fuerza === 'media').length;
    // Las señales débiles nunca bastan solas: hace falta al menos una fuerte para el nivel alto
    const nivel = S.some(s => s.fuerza === 'fuerte' && s.titulo.includes('lista negra')) || (fuertes && total >= 5) || (medias >= 4) ? 'alta' : fuertes || (medias && total >= 3) ? 'media' : datos < 3 ? 'faltan' : 'baja';
    S.sort((a, b) => PESO[b.fuerza] - PESO[a.fuerza]);
    return { nivel, senales: S, favor, datos, suplanta: S.some(s => s.tipo === 'Suplantación' && s.fuerza !== 'debil'), usuario: u };
  }
  return { numero, perfil, enlaces, analiza, esqueleto };
})();
if (typeof module !== 'undefined') module.exports = Redes;

if (typeof document !== 'undefined' && document.getElementById('f-redes')) (() => {
  const NIVEL = {
    alta: ['Sospecha alta', 'Sospechosa por estas razones. No abras sus enlaces ni compartas datos hasta confirmar por otro canal.', 'Alta'],
    media: ['Sospecha media', 'Hay señales que conviene comprobar antes de confiar.', 'Media'],
    baja: ['Sospecha baja', 'Con lo que escribiste hay pocas señales. Eso no demuestra que la cuenta sea real.', 'Informativa'],
    faltan: ['Faltan datos', 'Con tan poco no se puede valorar la cuenta. Completa al menos tres datos del perfil.', ''],
  };
  const FUERZA = { fuerte: 'Fuerte', media: 'Media', debil: 'Débil' };
  const GRANDES = /(^|\.)(google|facebook|instagram|tiktok|youtube|github|dropbox|whatsapp|twitter|x|linkedin|microsoft|sharepoint|telegram)\.com$|^(t\.me|wa\.me|youtu\.be|linktr\.ee|bit\.ly|tinyurl\.com|t\.co|cutt\.ly|is\.gd|goo\.gl|rb\.gy|ow\.ly|rebrand\.ly|shorturl\.at)$/;
  let lista; // se pide una sola vez, y solo si hay enlaces
  async function revisa(l) {
    let sinLista = false, negra = [];
    try { negra = await (lista ??= trae('lista_negra.json')); } catch { lista = undefined; sinLista = true; }
    const exactas = new Map(negra.map(f => [clave(f.url), f])), sitios = new Set(negra.map(f => { try { return new URL(f.url).hostname; } catch { return ''; } }));
    return { sinLista, enlaces: l.map(({ url, crudo }) => { const u = new URL(url), f = exactas.get(clave(url));
      return { url, ver: desactiva(url), senales: senales(u, crudo), lista: f ? `Figura como ${f.tipo} (${f.fuente}), vista el ${fecha(f.vista)}.` : '', mismoSitio: !f && !GRANDES.test(u.hostname) && sitios.has(u.hostname) }; }) };
  }

  const usuario = $('re-usuario');
  usuario.addEventListener('change', () => { const p = Redes.perfil(usuario.value); if (p.red && p.usuario) { usuario.value = p.usuario; if ([...$('re-red').options].some(o => o.value === p.red)) $('re-red').value = p.red; } });

  $('f-redes').addEventListener('submit', async e => {
    e.preventDefault();
    const v = i => $(i).value.trim(), caja = $('res-redes'), nums = {};
    const p = Redes.perfil(v('re-usuario')), red = p.red || v('re-red');
    if (!p.usuario) { di('res-redes', 'Falta la cuenta', 'Escribe el usuario, por ejemplo @cuenta, o pega la dirección del perfil.'); usuario.focus(); return; }
    for (const [k, i, t] of [['seguidores', 're-seguidores', 'seguidores'], ['seguidos', 're-seguidos', 'seguidos'], ['publicaciones', 're-publicaciones', 'publicaciones']]) {
      nums[k] = Redes.numero(v(i));
      if (v(i) && nums[k] == null) { di('res-redes', `No entendí el número de ${t}`, 'Escríbelo como lo ves en el perfil: 350, 1.234, 12,5 mil o 2 M.'); $(i).focus(); return; }
    }
    const bio = v('re-bio'), en = await revisa(Redes.enlaces(bio + '\n' + v('re-enlaces')));
    const r = Redes.analiza({ ...nums, usuario: p.usuario, nombre: v('re-nombre'), edad: v('re-edad'), foto: v('re-foto'), verificada: $('re-verificada').checked, bio, ...en,
      oficial: Redes.perfil(v('re-oficial')).usuario, nombreOficial: v('re-nombre-oficial'), conductas: [...document.querySelectorAll('#re-conductas input:checked')].map(x => x.value) }, { marcas: MARCAS });
    const [titulo, texto, sev] = NIVEL[r.nivel], n = r.senales.length;
    const pasos = [r.suplanta && 'Busca la cuenta oficial desde la página web de la persona o entidad, no desde los enlaces de este perfil.', r.nivel !== 'baja' && r.nivel !== 'faltan' && 'Toma capturas del perfil antes de reportarlo: puede cambiar de nombre o desaparecer.', r.nivel !== 'baja' && r.nivel !== 'faltan' && `Repórtala en ${red === 'Otra' ? 'la red' : red} desde el menú del perfil${r.suplanta ? ', como suplantación de identidad' : ''}.`].filter(Boolean);
    caja.innerHTML = `<div class="re-res re-${r.nivel}"><h3>${esc(titulo)}</h3><p><b>@${esc(r.usuario)}</b> · ${esc(red)}</p><p>${esc(texto)}</p>
      ${n ? `<h4>${n === 1 ? 'Una señal' : `${n} señales`}</h4><ul class="re-lista">${r.senales.map(s => `<li><span class="re-f ${s.fuerza}">${FUERZA[s.fuerza]}</span><div><b>${esc(s.titulo)}</b><small>${esc(s.tipo)}${s.detalle ? ' · ' + esc(s.detalle) : ''}</small></div></li>`).join('')}</ul>` : ''}
      ${r.favor.length ? `<h4>A favor</h4><ul>${r.favor.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
      ${en.sinLista && en.enlaces.length ? '<p><b>No se pudo cargar la lista negra.</b> Los enlaces solo se revisaron por su forma.</p>' : ''}
      ${pasos.length ? `<h4>Qué hacer</h4><ul>${pasos.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
      <p class="re-pie">Es una orientación, no una prueba de que la cuenta sea falsa. No acuses a nadie en público solo con este resultado.</p></div>`;
    if (sev && n) ofrece('res-redes', [Motor.hallazgo(`Cuenta sospechosa en ${red === 'Otra' ? 'redes sociales' : red}: @${r.usuario}`, sev, `@${r.usuario} (${red})`, 'Cuentas en redes', {
      desc: `${titulo}. Es una valoración por señales, no una confirmación de que la cuenta sea falsa.`, evidencia: r.senales.map(s => `[${FUERZA[s.fuerza]}] ${s.titulo}${s.detalle ? ': ' + s.detalle : ''}`).join('\n'), reco: pasos.join(' ') || 'Confirma la identidad por otro canal antes de confiar.' })]);
    caja.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  });
  $('f-redes').addEventListener('reset', () => { $('res-redes').innerHTML = ''; });
})();
