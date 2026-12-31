// OSINT y exposición: botones que abren la consulta YA ARMADA en el sitio de cada
// servicio, en otra pestaña. No instala nada, no pide claves, no guarda resultados,
// no extrae nada de forma automática. Solo abre la consulta para que el usuario la revise.
(function () {
  const $ = id => document.getElementById(id);
  const enc = encodeURIComponent;
  const g = q => 'https://www.google.com/search?q=' + enc(q);
  const tipoDe = t => /@/.test(t) ? 'correo' : /^\d{1,3}(\.\d{1,3}){3}$/.test(String(t).trim()) ? 'ip' : 'dominio';
  const limpia = t => String(t || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();

  function grupos(raw) {
    const q = String(raw || '').trim(), tipo = tipoDe(q), d = limpia(q);
    const OS = [], GG = [], DW = [];
    if (tipo === 'correo') {
      OS.push(['Epieos (correo)', 'https://epieos.com/'], ['Buscar el correo', g('"' + q + '"')]);
    } else {
      OS.push(
        ['Subdominios (crt.sh)', 'https://crt.sh/?q=%25.' + enc(d)],
        ['WHOIS / RDAP', 'https://rdap.org/domain/' + enc(d)],
        ['Registros DNS', 'https://www.nslookup.io/domains/' + enc(d) + '/dns-records/'],
        ['Historial (Archive.org)', 'https://web.archive.org/web/*/' + enc(d)],
        ['Tecnologías (BuiltWith)', 'https://builtwith.com/' + enc(d)],
        ['Escaneos (urlscan)', 'https://urlscan.io/' + (tipo === 'ip' ? 'ip/' : 'domain/') + enc(d)],
        ['Censys', 'https://search.censys.io/search?resource=hosts&q=' + enc(d)],
        ['Shodan', tipo === 'ip' ? 'https://www.shodan.io/host/' + enc(d) : 'https://www.shodan.io/search?query=' + enc(d)]
      );
    }
    if (tipo === 'dominio') {
      GG.push(
        ['Documentos', g('site:' + d + ' (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)')],
        ['Paneles de acceso', g('site:' + d + ' (inurl:login OR inurl:admin OR intitle:login)')],
        ['Copias de seguridad', g('site:' + d + ' (ext:bak OR ext:old OR ext:sql OR ext:zip OR inurl:backup)')],
        ['Directorios abiertos', g('site:' + d + ' intitle:"index of"')],
        ['Errores expuestos', g('site:' + d + ' ("sql syntax" OR "warning:" OR "fatal error")')],
        ['Config / credenciales', g('site:' + d + ' (ext:env OR ext:ini OR ext:conf OR ext:log)')],
        ['Subdominios', g('site:*.' + d + ' -www')],
        ['Menciones en GitHub', 'https://github.com/search?q=' + enc(d) + '&type=code'],
        ['En sitios de pegado', g('(site:pastebin.com OR site:ghostbin.com) ' + d)]
      );
    } else {
      GG.push(['Buscar en Google', g('"' + q + '"')], ['Menciones en GitHub', 'https://github.com/search?q=' + enc(q) + '&type=code']);
    }
    DW.push(
      ['Have I Been Pwned', 'https://haveibeenpwned.com/'],
      ['Mozilla Monitor', 'https://monitor.mozilla.org/'],
      ['Intelligence X', 'https://intelx.io/?s=' + enc(q)],
      ['Ransomware.live (víctimas)', 'https://www.ransomware.live/']
    );
    return { tipo, OS, GG, DW };
  }
  window.__osintGrupos = grupos; // para pruebas automáticas

  const chip = ([t, href]) => `<a class="chip-os" target="_blank" rel="noopener noreferrer" href="${href}">${t.replace(/</g, '&lt;')} ↗</a>`;
  const sec = (tit, arr, desc) => arr.length ? `<div class="os-grupo"><h3>${tit}</h3><p class="nota">${desc}</p><div class="chips-os">${arr.map(chip).join('')}</div></div>` : '';

  function pinta() {
    const cont = $('os-res'); if (!cont) return;
    const raw = $('os-obj').value;
    if (!String(raw || '').trim()) { cont.innerHTML = '<p class="nota">Escribe un dominio, IP, empresa o correo y pulsa «Preparar consultas».</p>'; return; }
    const G = grupos(raw);
    cont.innerHTML = '<p class="aviso-os">⚠️ Cada botón abre la consulta en el sitio del servicio (Google, crt.sh, Shodan, HIBP…), en otra pestaña. Lo que escribas viaja a ese tercero. Aquí no se guarda nada. Úsalo solo en objetivos tuyos o con autorización.</p>'
      + sec('OSINT · huella pública', G.OS, 'Registro del dominio, DNS, subdominios, tecnologías y exposición en Internet.')
      + sec('Google · búsquedas armadas (dorks)', G.GG, 'No extrae resultados: abre la búsqueda en Google para que tú la revises.')
      + sec('Exposición / Dark Web', G.DW, 'Servicios legítimos de consulta de filtraciones y víctimas de ransomware. Escribe tu dato en el buscador del sitio. No entramos a mercados ni foros.');
  }
  if ($('os-prep')) $('os-prep').addEventListener('click', pinta);
  if ($('os-obj')) $('os-obj').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); pinta(); } });
})();
