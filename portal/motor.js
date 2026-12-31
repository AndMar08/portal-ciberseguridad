// Motor de análisis: reglas y lectores. No toca la página ni envía nada; todo el texto que devuelve se escapa al mostrarlo.
const Motor = (() => {
const SEV = ['Crítica', 'Alta', 'Media', 'Baja', 'Informativa'];
const corta = (s, n = 1500) => { s = String(s ?? '').trim(); if (s.length <= n) return s; let c = s.slice(0, n); const p = Math.max(c.lastIndexOf('. '), c.lastIndexOf('; '), c.lastIndexOf(', '), c.lastIndexOf(' ')); if (p > n * 0.6) c = c.slice(0, p + 1).trim(); return c.replace(/[,;.]$/, '') + '…'; };
const hallazgo = (titulo, sev, activo, origen, x = {}) => ({ titulo: corta(titulo, 200), sev: SEV.includes(sev) ? sev : 'Informativa', activo: corta(activo, 300), origen, desc: corta(x.desc), evidencia: corta(x.evidencia), reco: corta(x.reco), refs: [...new Set((x.refs || []).filter(Boolean).map(r => corta(r, 300)))].slice(0, 20) });
const porCvss = n => n >= 9 ? 'Crítica' : n >= 7 ? 'Alta' : n >= 4 ? 'Media' : n > 0 ? 'Baja' : 'Informativa';

// ---------- Código estático ----------
const JS = 'js jsx ts tsx mjs cjs vue svelte html', PY = 'py', PHP = 'php phtml', JAVA = 'java kt scala', CS = 'cs cshtml', GO = 'go', RB = 'rb erb', TODO = '';
const CONS = 'Usa consultas con parámetros; nunca unas texto del usuario a la consulta.';
const SQL = '(?:select\\s.+\\sfrom|insert\\s+into|update\\s.+\\sset|delete\\s+from)\\s';
// [id, título, severidad, CWE, extensiones, expresión, recomendación]
const REGLAS = [
 ['sql-js', 'Posible inyección SQL', 'Alta', 89, JS, new RegExp('[`"\']\\s*' + SQL + '.*(?:\\$\\{|["\']\\s*\\+)', 'i'), CONS],
 ['sql-py', 'Posible inyección SQL', 'Alta', 89, PY, new RegExp('(?:\\bf["\'].*' + SQL + '.*\\{|["\'].*' + SQL + '.*["\']\\s*(?:%|\\+|\\.format))', 'i'), CONS],
 ['sql-php', 'Posible inyección SQL', 'Alta', 89, PHP, new RegExp('["\'].*' + SQL + '.*(?:\\$_(?:GET|POST|REQUEST|COOKIE)|["\']\\s*\\.\\s*\\$|\\$\\w+)', 'i'), CONS],
 ['sql-java', 'Posible inyección SQL', 'Alta', 89, `${JAVA} ${CS} ${GO}`, new RegExp('"\\s*' + SQL + '.*(?:"\\s*\\+|%s)', 'i'), CONS],
 ['cmd-js', 'Posible ejecución de comandos', 'Alta', 78, JS, /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|req\.)/, 'Usa execFile o spawn con argumentos separados y una lista de valores permitidos.'],
 ['cmd-py', 'Posible ejecución de comandos', 'Alta', 78, PY, /\bos\.(?:system|popen)\s*\((?!\s*["'][^"']*["']\s*\))|subprocess\.\w+\(.*shell\s*=\s*True/, 'Usa subprocess con una lista de argumentos y shell=False.'],
 ['cmd-php', 'Posible ejecución de comandos', 'Alta', 78, PHP, /\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(.*\$/, 'Evita ejecutar comandos; si es imprescindible, usa escapeshellarg y valores permitidos.'],
 ['cmd-java', 'Posible ejecución de comandos', 'Alta', 78, `${JAVA} ${CS}`, /Runtime\.getRuntime\(\)\.exec\([^)]*\+|Process\.Start\([^)]*\+/, 'Pasa los argumentos por separado y valida contra una lista permitida.'],
 ['eval-js', 'Ejecuta texto como código', 'Alta', 95, JS, /\beval\s*\((?!\s*["'][^"']*["']\s*\))|new\s+Function\s*\(/, 'Reemplaza eval por JSON.parse o lógica explícita.'],
 ['eval-py', 'Ejecuta texto como código', 'Alta', 95, PY, /(?<![\w.])(?:eval|exec)\s*\((?!\s*["'][^"']*["']\s*\))/, 'Usa ast.literal_eval o lógica explícita.'],
 ['eval-php', 'Ejecuta texto como código', 'Alta', 95, PHP, /\b(?:eval|assert|create_function)\s*\(.*\$/, 'Elimina eval y usa lógica explícita.'],
 ['xss-js', 'Posible XSS: escribe HTML sin escapar', 'Media', 79, JS, /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!\s*["'`][^$+]*["'`]\s*;?\s*$)|document\.write\s*\(|dangerouslySetInnerHTML|v-html\s*=|insertAdjacentHTML\s*\(/, 'Usa textContent o limpia el HTML con una librería como DOMPurify.'],
 ['xss-php', 'Posible XSS: imprime datos del usuario', 'Alta', 79, PHP, /(?:echo|print|<\?=)\s*(?!.*(?:htmlspecialchars|htmlentities|intval)).*\$_(?:GET|POST|REQUEST|COOKIE)/, 'Pasa el valor por htmlspecialchars antes de mostrarlo.'],
 ['xss-plantilla', 'Plantilla sin escape automático', 'Media', 79, `${PY} html ${RB} ${CS}`, /\|\s*safe\b|autoescape\s*(?:=\s*False|false|off)|mark_safe\s*\(|Html\.Raw\s*\(|\.html_safe\b/, 'Mantén el escape automático y limpia el HTML que deba aceptarse.'],
 ['deser-py', 'Carga objetos de forma insegura', 'Alta', 502, PY, /\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(|yaml\.load\s*\((?!.*Safe)/, 'Usa JSON o yaml.safe_load con datos que no controlas.'],
 ['deser-php', 'Carga objetos de forma insegura', 'Alta', 502, PHP, /\bunserialize\s*\(.*\$/, 'Usa json_decode en lugar de unserialize.'],
 ['deser-java', 'Carga objetos de forma insegura', 'Alta', 502, `${JAVA} ${CS}`, /new\s+ObjectInputStream\s*\(|BinaryFormatter\s*\(/, 'Usa un formato de datos simple, como JSON, y valida los tipos.'],
 ['ruta', 'Posible acceso a archivos fuera de la carpeta', 'Alta', 22, `${JS} ${PY} ${PHP}`, /\b(?:readFile(?:Sync)?|createReadStream|sendFile|open|include|require|include_once|require_once|file_get_contents)\s*\(?.*(?:req\.(?:query|params|body)|request\.(?:args|form|GET|POST)|\$_(?:GET|POST|REQUEST))/, 'Compara la ruta resuelta con la carpeta permitida o usa identificadores.'],
 ['ssrf', 'Posible petición a una dirección que elige el usuario (SSRF)', 'Alta', 918, `${JS} ${PY} ${PHP}`, /\b(?:fetch|axios(?:\.\w+)?|requests\.\w+|urlopen|curl_init|http\.get)\s*\(.*(?:req\.(?:query|params|body)|request\.(?:args|form|GET|POST)|\$_(?:GET|POST|REQUEST))/, 'Permite solo dominios concretos y bloquea las IP internas.'],
 ['redir', 'Posible redirección abierta', 'Media', 601, `${JS} ${PY} ${PHP}`, /\bredirect\s*\(.*(?:req\.(?:query|params|body)|request\.(?:args|GET))|header\s*\(\s*["']Location:.*\$_(?:GET|REQUEST)/i, 'Redirige solo a rutas propias o a una lista permitida.'],
 ['xxe', 'Lector XML que puede leer archivos (XXE)', 'Media', 611, `${JAVA} ${PHP} ${PY}`, /DocumentBuilderFactory\.newInstance\(|SAXParserFactory\.newInstance\(|LIBXML_NOENT|resolve_entities\s*=\s*True/, 'Desactiva DTD y entidades externas.'],
 ['hash', 'Usa MD5 o SHA-1', 'Media', 328, TODO, /\b(?:md5|sha1)\s*\(|createHash\s*\(\s*["'](?:md5|sha1)|getInstance\s*\(\s*"(?:MD5|SHA-?1)"|hashlib\.(?:md5|sha1)|\b(?:MD5|SHA1)\.Create\(/i, 'Para contraseñas usa Argon2 o bcrypt; para integridad, SHA-256.'],
 ['cifra', 'Cifrado débil', 'Alta', 327, TODO, /\b(?:DES|RC4|ARCFOUR|DESede)\b.*(?:Cipher|new|encrypt)|["'](?:AES|DES)\/ECB|MODE_ECB|aes-\d+-ecb|createCipher\s*\(/i, 'Usa AES-GCM con un nonce único.'],
 ['azar', 'Azar predecible en un valor de seguridad', 'Media', 338, TODO, /(?:token|secret|passw|otp|session|codigo|clave)\w*\s*[:=].*(?:Math\.random\s*\(|random\.(?:random|randint|choice)\s*\(|\bmt_rand\s*\(|\brand\s*\(|new Random\()/i, 'Usa un generador seguro: crypto, secrets o random_bytes.'],
 ['tls', 'No comprueba el certificado', 'Alta', 295, TODO, /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED.*0|ServerCertificateValidationCallback.*true/i, 'Deja activa la comprobación y agrega tu autoridad si es interna.'],
 ['cors', 'CORS abierto a cualquier sitio', 'Media', 942, TODO, /Access-Control-Allow-Origin["']?\s*[,:=)]+\s*["']?\*|\borigin\s*:\s*(?:["']\*["']|true\b)|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|AllowAnyOrigin\s*\(/i, 'Indica los dominios permitidos.'],
 ['debug', 'Modo de depuración activo', 'Media', 489, TODO, /\bDEBUG\s*=\s*True\b|\.run\s*\(.*debug\s*=\s*True|APP_DEBUG\s*=\s*true|display_errors["']?\s*[,=]\s*["']?(?:1|On)/i, 'Desactívalo en producción.'],
 ['csrf', 'Protección CSRF desactivada', 'Media', 352, TODO, /@csrf_exempt|csrf\(\)\.disable\(|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*\(\s*\w+\s*->\s*\w+\.disable/i, 'Mantén la protección en los formularios con sesión.'],
 ['cookie', 'Cookie sin protección', 'Baja', 614, TODO, /(?:httpOnly|secure)\s*:\s*false|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False/i, 'Activa HttpOnly, Secure y SameSite.'],
 ['jwt', 'JWT sin verificar la firma', 'Alta', 347, TODO, /verify_signature["']?\s*:\s*False|algorithms?["']?\s*[:=]\s*\[?\s*["']none["']|jwt\.decode\s*\([^)]*verify\s*=\s*False/i, 'Verifica la firma y fija el algoritmo.'],
 ['k-aws', 'Clave de AWS en el código', 'Crítica', 798, TODO, /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, 'Revócala hoy y guárdala en un gestor de secretos.', 1],
 ['k-priv', 'Clave privada en el código', 'Crítica', 798, TODO, /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY/, 'Genera otra clave y elimina esta del historial.', 1],
 ['k-token', 'Token de un servicio en el código', 'Crítica', 798, TODO, /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|xox[baprs]-[A-Za-z0-9-]{20,}|sk_live_[A-Za-z0-9]{20,}|AIza[\w-]{35}|glpat-[\w-]{20,}|SG\.[\w-]{20,}\.[\w-]{20,})/, 'Revócalo hoy y guárdalo en un gestor de secretos.', 1],
 ['k-pass', 'Contraseña o clave escrita en el código', 'Alta', 798, TODO, /(?:passw(?:or)?d|contrase(?:ñ|n)a|secret(?:_?key)?|api_?key|auth_?token|access_?token)["']?\s*[:=]\s*["'](?!\s*["'])(?![^"']*(?:\$\{|\{\{|<|process\.env|example|ejemplo|changeme|your|xxx|\*\*\*))[^"'\s]{8,}["']/i, 'Pásala a una variable de entorno o gestor de secretos, y cámbiala.', 1],
 ['k-url', 'Contraseña dentro de una dirección de conexión', 'Alta', 798, TODO, /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp|https?):\/\/[^\s:@\/"'$<{]+:[^\s:@\/"'$<{]{4,}@/i, 'Pásala a una variable de entorno y cámbiala.', 1],
 ['docker-root', 'Imagen Docker sin versión fija', 'Baja', 1104, 'dockerfile', /^FROM\s+\S+:latest\b/i, 'Fija una versión concreta.'],
];
const IGNORA = /(^|\/)(node_modules|vendor|bower_components|dist|build|out|target|\.git|\.next|venv|\.venv|site-packages|__pycache__|coverage)\/|\.min\.(js|css)$|\.map$/i;
const LEE = /\.(jsx?|tsx?|mjs|cjs|vue|svelte|html?|py|php|phtml|java|kt|scala|cs|cshtml|go|rb|erb|ya?ml|json|env|ini|conf|cfg|toml|xml|properties|sh|ps1|sql|tf|txt|lock|mod)$|(^|\/)(\.env[\w.]*|Dockerfile|Gemfile|composer\.lock)$/i;
const MANIF = /(^|\/)(package-lock\.json|requirements[\w-]*\.txt|composer\.lock|go\.mod|Gemfile\.lock|poetry\.lock|Cargo\.lock|pom\.xml)$/i;
const sirve = ruta => !IGNORA.test(ruta) && LEE.test(ruta);
const tapa = s => s.replace(/([A-Za-z0-9+\/_=.-]{4})[A-Za-z0-9+\/_=.-]{4,}/g, '$1••••');

function codigo(archivos) {
  const R = [];
  for (const { ruta, texto } of archivos) {
    if (!sirve(ruta) || MANIF.test(ruta) || /(^|\/)(yarn|pnpm-lock)/.test(ruta)) continue;
    const base = ruta.split('/').pop().toLowerCase(), ext = base === 'dockerfile' ? 'dockerfile' : base.split('.').pop();
    const reglas = REGLAS.filter(r => !r[4] || r[4].split(' ').includes(ext)); const cuenta = {};
    texto.split('\n').forEach((l, i) => {
      if (l.length > 2000 || /^\s*(\/\/|\*|\/\*|<!--)/.test(l) || (/^\s*#/.test(l) && ext !== 'php')) l = l.length > 2000 ? '' : (/PRIVATE KEY|AKIA|gh[pousr]_/.test(l) ? l : '');
      const conClave = l && REGLAS.some(r => r[7] && r[5].test(l));
      if (l) for (const [id, t, s, cwe, , re, reco, secreto] of reglas) if (re.test(l) && (cuenta[id] = (cuenta[id] || 0) + 1) <= 20)
        R.push({ ...hallazgo(t, s, `${ruta}:${i + 1}`, 'Código estático', { desc: `Regla ${id}. Es una coincidencia de patrón: ${secreto ? 'confirma que la clave sea real. Aquí se muestra oculta.' : 'confirma si se puede aprovechar.'}`, evidencia: (conClave ? tapa(l) : l).trim().slice(0, 300), reco, refs: [`CWE-${cwe}`] }), regla: id });
    });
  }
  return R.sort((a, b) => SEV.indexOf(a.sev) - SEV.indexOf(b.sev));
}

function dependencias(archivos) {
  const D = new Map(), add = (ecosystem, name, version, ruta) => { version = String(version || '').replace(/^v(?=\d)/, ''); if (name && /^\d[\w.+-]*$/.test(version)) D.set(`${ecosystem}|${name}|${version}`, { ecosystem, name, version, ruta }); };
  for (const { ruta, texto } of archivos) {
    if (/(^|\/)node_modules\/|(^|\/)vendor\//.test(ruta)) continue; const b = ruta.split('/').pop().toLowerCase();
    try {
      if (b === 'package-lock.json') { const j = JSON.parse(texto); Object.entries(j.packages || {}).forEach(([k, v]) => k && add('npm', v.name || k.split('node_modules/').pop(), v.version, ruta)); const baja = d => Object.entries(d || {}).forEach(([k, v]) => { add('npm', k, v.version, ruta); baja(v.dependencies); }); if (!j.packages) baja(j.dependencies); }
      else if (/^requirements.*\.txt$/.test(b)) texto.split('\n').forEach(l => { const m = l.match(/^\s*([\w.-]+)(?:\[[^\]]*\])?\s*==\s*([\w.+-]+)/); if (m) add('PyPI', m[1], m[2], ruta); });
      else if (b === 'composer.lock') { const j = JSON.parse(texto); [...(j.packages || []), ...(j['packages-dev'] || [])].forEach(p => add('Packagist', p.name, p.version, ruta)); }
      else if (b === 'go.mod') texto.split('\n').forEach(l => { const m = l.match(/^\s*(?:require\s+)?([\w.-]+\.[\w.-]+\/\S+)\s+v([\w.+-]+)/); if (m) add('Go', m[1], m[2], ruta); });
      else if (b === 'gemfile.lock') texto.split('\n').forEach(l => { const m = l.match(/^ {4}([\w.-]+) \(([\w.]+)\)/); if (m) add('RubyGems', m[1], m[2], ruta); });
      else if (b === 'poetry.lock' || b === 'cargo.lock') texto.split('[[package]]').slice(1).forEach(p => add(b[0] === 'p' ? 'PyPI' : 'crates.io', p.match(/^name = "([^"]+)"/m)?.[1], p.match(/^version = "([^"]+)"/m)?.[1], ruta));
      else if (b === 'pom.xml') for (const m of texto.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) { const g = n => m[1].match(new RegExp(`<${n}>\\s*([^<$]+?)\\s*</${n}>`))?.[1]; if (g('groupId') && g('artifactId')) add('Maven', `${g('groupId')}:${g('artifactId')}`, g('version'), ruta); }
    } catch { /* archivo incompleto: se omite */ }
  }
  return [...D.values()];
}
// Un hallazgo por librería, con todas sus fallas
function deOsv(dep, vs) {
  const S = vs.map(v => ({ CRITICAL: 'Crítica', HIGH: 'Alta', MODERATE: 'Media', MEDIUM: 'Media', LOW: 'Baja' })[String(v.database_specific?.severity || '').toUpperCase()] || 'Media');
  const fijas = [...new Set(vs.flatMap(v => (v.affected || []).filter(a => a.package?.name === dep.name).flatMap(a => (a.ranges || []).flatMap(r => (r.events || []).map(e => e.fixed).filter(Boolean)))))].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
  return hallazgo(`Librería vulnerable: ${dep.name} ${dep.version}`, SEV.find(x => S.includes(x)), dep.ruta, 'Dependencias', { desc: vs.map((v, i) => `${v.id} (${S[i]}): ${v.summary || corta(v.details, 120)}`).join('\n'), evidencia: `${dep.name} ${dep.version} (${dep.ecosystem}), ${vs.length} ${vs.length === 1 ? 'falla conocida' : 'fallas conocidas'}`, reco: fijas.length ? `Actualiza a la última versión estable. Versiones que corrigen alguna falla: ${fijas.slice(-6).join(', ')}.` : 'Busca una alternativa: no figura versión corregida.', refs: vs.flatMap(v => [...(v.aliases || []).filter(a => a.startsWith('CVE-')), `https://osv.dev/vulnerability/${v.id}`]) });
}

// ---------- API: OpenAPI 3 y Swagger 2, contra OWASP API Security Top 10 (2023) ----------
function api(d) {
  if (!d || typeof d !== 'object' || !d.paths || !(d.openapi || d.swagger)) throw Error('No es una especificación OpenAPI o Swagger');
  const R = [], v2 = !!d.swagger, ori = 'API', add = (t, s, a, x) => R.push(hallazgo(t, s, a, ori, x)), ref = n => [`OWASP API${n}:2023`];
  const de = (o, n = 0) => { while (o && o.$ref && n++ < 20) o = String(o.$ref).startsWith('#/') ? o.$ref.slice(2).split('/').reduce((a, k) => a?.[k.replace(/~1/g, '/').replace(/~0/g, '~')], d) : null; return o || {}; };
  const esq = v2 ? d.securityDefinitions || {} : d.components?.securitySchemes || {};
  const srv = v2 ? (d.schemes || []).map(s => `${s}://${d.host || ''}${d.basePath || ''}`) : (d.servers || []).map(s => String(s.url));
  srv.filter(s => /^http:/i.test(s) && !/localhost|127\.0\.0\.1/.test(s)).forEach(s => add('La API acepta conexiones sin cifrar', 'Alta', s, { desc: 'Los datos y credenciales viajan legibles.', reco: 'Publica solo por https.', refs: ref(8) }));
  if (!Object.keys(esq).length) add('No declara ningún método de autenticación', 'Alta', d.info?.title || 'API', { desc: 'La especificación no define esquemas de seguridad.', reco: 'Define OAuth 2, OpenID Connect o un token, y aplícalo.', refs: ref(2) });
  Object.entries(esq).forEach(([n, e]) => { e = de(e);
    if (e.type === 'apiKey' && e.in === 'query') add('La clave de la API viaja en la dirección', 'Media', n, { desc: 'Las direcciones quedan en registros e historiales.', reco: 'Envía la clave en una cabecera.', refs: ref(2) });
    if (e.type === 'basic' || (e.type === 'http' && /basic/i.test(e.scheme || ''))) add('Usa autenticación básica', 'Media', n, { desc: 'Envía usuario y contraseña en cada petición.', reco: 'Cambia a tokens de corta duración.', refs: ref(2) });
    if (e.type === 'oauth2' && (e.flow === 'implicit' || e.flows?.implicit)) add('Usa el flujo OAuth implícito', 'Media', n, { desc: 'Está desaconsejado porque expone el token.', reco: 'Usa código de autorización con PKCE.', refs: ref(2) }); });
  let total = 0; const sin429 = [], sinTope = [], SENS = /passw|contrase|secret|token|cvv|card_?number|tarjeta|ssn|private_?key/i;
  const props = (s, n = 0, vis = new Set()) => { s = de(s); if (n > 5 || vis.has(s)) return []; vis.add(s); return [...Object.entries(s.properties || {}).flatMap(([k, v]) => [[k, de(v)], ...props(v, n + 1, vis)]), ...(s.items ? props(s.items, n + 1, vis) : []), ...['allOf', 'anyOf', 'oneOf'].flatMap(k => (s[k] || []).flatMap(x => props(x, n + 1, vis)))]; };
  for (const [ruta, item0] of Object.entries(d.paths)) { const item = de(item0);
    for (const m of ['get', 'post', 'put', 'patch', 'delete']) { const o = item[m]; if (!o) continue; total++;
      const donde = `${m.toUpperCase()} ${ruta}`, seg = o.security ?? d.security ?? [], libre = !seg.length || seg.some(s => !Object.keys(s).length);
      const pars = [...(item.parameters || []), ...(o.parameters || [])].map(p => de(p)), resp = o.responses || {}, publica = /login|signin|token|register|signup|health|status|public|forgot|reset/i.test(ruta);
      const ids = pars.filter(p => p.in === 'path' && /id$|uuid|codigo|numero/i.test(p.name || '')).map(p => p.name);
      if (libre && !publica && Object.keys(esq).length) add(m === 'get' ? 'Consulta sin autenticación' : 'Operación que cambia datos sin autenticación', m === 'get' ? 'Media' : 'Alta', donde, { desc: 'La operación no exige credenciales según la especificación.', reco: 'Exige autenticación o documenta por qué es pública.', refs: ref(2) });
      if (ids.length && !libre) add('Comprobar acceso a objetos ajenos (BOLA)', 'Informativa', donde, { desc: `Recibe ${ids.join(', ')}. La especificación no permite saber si se valida el dueño.`, reco: 'Prueba con dos usuarios: uno no debe ver ni cambiar los objetos del otro.', refs: ref(1) });
      if (/admin|internal|debug|config|actuator/i.test(ruta)) add('Función administrativa expuesta en la API', libre ? 'Alta' : 'Media', donde, { desc: 'La ruta parece administrativa o interna.', reco: 'Exige un rol específico y sepárala de la API pública.', refs: ref(5) });
      pars.filter(p => p.in === 'query' && SENS.test(p.name || '')).forEach(p => add('Dato sensible en la dirección', 'Alta', donde, { desc: `El parámetro ${p.name} queda en registros e historiales.`, reco: 'Envíalo en el cuerpo o en una cabecera.', refs: ref(8) }));
      pars.filter(p => p.in !== 'path' && /^(url|uri|callback|webhook|redirect|image_?url)$/i.test(p.name || '')).forEach(p => add('Recibe una dirección del usuario: comprobar SSRF', 'Media', donde, { desc: `Parámetro ${p.name}.`, reco: 'Permite solo dominios concretos y bloquea IP internas.', refs: ref(7) }));
      if (!resp['429']) sin429.push(donde);
      const ok = Object.entries(resp).filter(([c]) => /^2/.test(c)).map(([, r]) => { r = de(r); return r.schema || Object.values(r.content || {})[0]?.schema; }).filter(Boolean);
      const sal = [...new Set(ok.flatMap(s => props(s)).filter(([k, v]) => SENS.test(k) && !v.writeOnly).map(([k]) => k))];
      if (sal.length && !/login|token|auth/i.test(ruta)) add('La respuesta puede incluir datos sensibles', 'Alta', donde, { desc: `Campos: ${sal.slice(0, 8).join(', ')}.`, reco: 'Quita esos campos de la respuesta.', refs: ref(3) });
      if (m === 'get' && ok.some(s => de(s).type === 'array') && !pars.some(p => /limit|size|page|per_page|top/i.test(p.name || ''))) sinTope.push(donde);
      const cuerpo = v2 ? pars.find(p => p.in === 'body')?.schema : Object.values(de(o.requestBody).content || {})[0]?.schema;
      if (cuerpo) { const pr = props(cuerpo).filter(([k, v]) => /^(role|rol|is_?admin|admin|permissions|balance|saldo|status|verified)$/i.test(k) && !v.readOnly).map(([k]) => k); if (pr.length) add('El usuario podría cambiar campos protegidos', 'Media', donde, { desc: `El cuerpo acepta: ${[...new Set(pr)].join(', ')}.`, reco: 'Ignora esos campos o márcalos como readOnly.', refs: ref(3) }); }
    } }
  const varios = (l, t, desc, reco) => l.length && add(t, 'Baja', `${l.length} de ${total} operaciones`, { desc, evidencia: l.slice(0, 15).join('\n'), reco, refs: ref(4) });
  varios(sin429, 'No declara límite de peticiones', 'Ninguna respuesta 429 documentada.', 'Limita por usuario y por IP, y documenta la respuesta 429.');
  varios(sinTope, 'Listados sin límite de resultados', 'Devuelven listas sin parámetro de paginación.', 'Agrega paginación con un máximo.');
  return { total, titulo: d.info?.title || 'API', hallazgos: R.sort((a, b) => SEV.indexOf(a.sev) - SEV.indexOf(b.sev)) };
}

// ---------- Importar resultados de otras herramientas ----------
const plano = h => { const d = new DOMParser().parseFromString(String(h || ''), 'text/html'); d.querySelectorAll('p,br,li,div').forEach(e => e.append('\n')); return d.body.textContent.replace(/[ \t]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim(); };
const hijo = (e, n) => [...e.children].find(c => c.tagName === n)?.textContent.trim() || '';
const hijos = (e, n) => [...e.children].filter(c => c.tagName === n).map(c => c.textContent.trim());
const NIV = { critical: 'Crítica', high: 'Alta', medium: 'Media', moderate: 'Media', low: 'Baja', info: 'Informativa', information: 'Informativa', informational: 'Informativa', log: 'Informativa', error: 'Alta', warning: 'Media', note: 'Baja', none: 'Informativa' };
const niv = s => NIV[String(s || '').toLowerCase()] || 'Informativa';
const LECTORES = {
  nessus: ['Nessus', d => [...d.querySelectorAll('ReportHost')].flatMap(h => [...h.children].filter(c => c.tagName === 'ReportItem').map(i => hallazgo(i.getAttribute('pluginName'), ['Informativa', 'Baja', 'Media', 'Alta', 'Crítica'][+i.getAttribute('severity')], `${h.getAttribute('name')}${+i.getAttribute('port') ? ':' + i.getAttribute('port') : ''}`, 'Nessus', { desc: hijo(i, 'description'), evidencia: hijo(i, 'plugin_output'), reco: hijo(i, 'solution').replace(/^n\/a$/i, ''), refs: [...hijos(i, 'cve'), ...hijo(i, 'see_also').split('\n')] })))],
  burp: ['Burp Suite', d => [...d.querySelectorAll('issues > issue')].map(i => hallazgo(hijo(i, 'name'), niv(hijo(i, 'severity')), hijo(i, 'host') + hijo(i, 'path'), 'Burp Suite', { desc: plano(hijo(i, 'issueBackground')), evidencia: `${plano(hijo(i, 'issueDetail'))}\nConfianza: ${hijo(i, 'confidence')}`, reco: plano(hijo(i, 'remediationDetail') || hijo(i, 'remediationBackground')) }))],
  zapxml: ['ZAP', d => [...d.querySelectorAll('site')].flatMap(s => [...s.querySelectorAll('alertitem')].map(i => hallazgo(hijo(i, 'name') || hijo(i, 'alert'), ['Informativa', 'Baja', 'Media', 'Alta'][+hijo(i, 'riskcode')], s.getAttribute('name'), 'ZAP', { desc: plano(hijo(i, 'desc')), evidencia: [...i.querySelectorAll('instance > uri')].slice(0, 10).map(u => u.textContent).join('\n'), reco: plano(hijo(i, 'solution')), refs: [+hijo(i, 'cweid') > 0 && `CWE-${hijo(i, 'cweid')}`] })))],
  openvas: ['OpenVAS', d => [...d.querySelectorAll('results > result')].map(i => { const t = i.querySelector('nvt'); return hallazgo(hijo(i, 'name'), porCvss(parseFloat(hijo(i, 'severity'))), `${([...i.children].find(c => c.tagName === 'host')?.firstChild?.textContent || '').trim()} ${hijo(i, 'port')}`, 'OpenVAS', { desc: hijo(i, 'description'), reco: t?.querySelector('solution')?.textContent, refs: [...(t?.querySelectorAll('refs > ref[type=cve]') || [])].map(r => r.getAttribute('id')) }); })],
};
function xml(texto) {
  const d = new DOMParser().parseFromString(texto, 'application/xml'); if (d.querySelector('parsererror')) throw Error('El archivo XML está incompleto o dañado');
  const t = d.documentElement.tagName; if (t === 'nmaprun') return { nombre: 'Nmap', nmap: true };
  const k = /^NessusClientData/.test(t) ? 'nessus' : t === 'issues' ? 'burp' : t === 'OWASPZAPReport' ? 'zapxml' : d.querySelector('results > result > nvt') ? 'openvas' : null;
  if (!k) throw Error('No reconozco este XML'); return { nombre: LECTORES[k][0], hallazgos: LECTORES[k][1](d) };
}
// Puertos que casi nunca deberían estar abiertos a todos
const RIESGO = { 21: 'FTP, sin cifrado', 23: 'Telnet, sin cifrado', 135: 'RPC de Windows', 139: 'NetBIOS', 445: 'SMB, archivos de Windows', 1433: 'SQL Server', 1521: 'Oracle', 2375: 'Docker sin protección', 3306: 'MySQL', 3389: 'Escritorio remoto', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
const puertoExpuesto = (ip, n, origen, ev = '') => hallazgo(`Servicio sensible accesible: ${RIESGO[n]}`, [23, 2375, 6379, 9200, 11211, 27017].includes(+n) ? 'Alta' : 'Media', `${ip}:${n}`, origen, { desc: 'El puerto acepta conexiones desde donde se hizo la prueba.', evidencia: ev || `Puerto ${n}/tcp abierto`, reco: 'Ciérralo o permite solo los equipos que lo necesitan. Exige autenticación y cifrado.' });
const CAB = { 'content-security-policy': 'Content-Security-Policy', 'x-content-type-options': 'X-Content-Type-Options', 'x-frame-options': 'X-Frame-Options', 'referrer-policy': 'Referrer-Policy' };
// Revisa un mapa de cabeceras de respuesta (claves en minúscula)
function cabeceras(c, activo, https, origen) {
  const R = [], falta = Object.keys(CAB).filter(k => !c[k] && !(k === 'x-frame-options' && /frame-ancestors/i.test(c['content-security-policy'] || ''))).map(k => CAB[k]);
  if (https && !c['strict-transport-security']) falta.unshift('Strict-Transport-Security');
  if (falta.length) R.push(hallazgo('Faltan cabeceras de seguridad', 'Baja', activo, origen, { desc: 'El navegador no recibe instrucciones que limitan ataques como XSS o clickjacking.', evidencia: `No aparecen: ${falta.join(', ')}`, reco: 'Agrega esas cabeceras en el servidor web o en la aplicación.', refs: ['CWE-693'] }));
  const v = ['server', 'x-powered-by', 'x-aspnet-version'].filter(k => /\d+\.\d+/.test(c[k] || '')).map(k => `${k}: ${c[k]}`);
  if (v.length) R.push(hallazgo('El servidor revela su versión', 'Baja', activo, origen, { desc: 'Facilita buscar fallas conocidas de esa versión.', evidencia: v.join('\n'), reco: 'Oculta la versión y comprueba que esté actualizada.', refs: ['CWE-200'] }));
  if (c['access-control-allow-origin'] === '*') R.push(hallazgo('Cualquier sitio puede leer las respuestas (CORS)', 'Baja', activo, origen, { evidencia: 'access-control-allow-origin: *', reco: 'Permite solo los dominios necesarios, salvo que el contenido sea público.', refs: ['CWE-942'] }));
  return R;
}
function deRed(j) {
  const R = [];
  for (const e of j.equipos || []) for (const s of [].concat(e.servicios || [])) { const a = `${e.ip}:${s.puerto}`;
    if (RIESGO[s.puerto]) R.push(puertoExpuesto(e.ip, s.puerto, 'PowerShell', [e.nombre, s.banner].filter(Boolean).join('\n')));
    if (s.web) R.push(...cabeceras(s.cabeceras || {}, a, !!s.tls, 'PowerShell'));
    if (/^(Ssl|Tls$|Tls11)/.test(s.tls || '')) R.push(hallazgo('Cifrado antiguo', 'Media', a, 'PowerShell', { evidencia: `Negoció ${s.tls}`, reco: 'Permite solo TLS 1.2 y 1.3.', refs: ['CWE-327'] }));
    if (s.vence && Date.parse(s.vence) < Date.now()) R.push(hallazgo('Certificado vencido', 'Media', a, 'PowerShell', { evidencia: `Venció el ${s.vence}`, reco: 'Renueva el certificado.', refs: ['CWE-298'] })); }
  return R;
}
const deNuclei = n => hallazgo(n.info.name, niv(n.info.severity), n['matched-at'] || n.host, 'Nuclei', { desc: n.info.description, evidencia: [n['template-id'], ...(n['extracted-results'] || [])].join('\n'), reco: n.info.remediation, refs: [...[].concat(n.info.classification?.['cve-id'] || []).map(x => String(x).toUpperCase()), ...[].concat(n.info.reference || [])] });
function importa(texto) {
  texto = texto.replace(/^\uFEFF/, '').trim();
  if (texto[0] === '<') return xml(texto);
  let j; try { j = JSON.parse(texto); } catch { try { j = texto.split('\n').filter(l => l.trim()).map(l => JSON.parse(l)); } catch { throw Error('No reconozco este formato'); } }
  if (Array.isArray(j) ? j[0]?.info?.name && j[0]['template-id'] : j['template-id'] && j.info) return { nombre: 'Nuclei', hallazgos: [].concat(j).filter(n => n.info).map(deNuclei) };
  if (j.tipo === 'portal-red') return { nombre: 'PowerShell', hallazgos: deRed(j), equipos: j.equipos.length };
  if (Array.isArray(j.site)) return { nombre: 'ZAP', hallazgos: j.site.flatMap(s => (s.alerts || []).map(a => hallazgo(a.name || a.alert, ['Informativa', 'Baja', 'Media', 'Alta'][+a.riskcode], s['@name'], 'ZAP', { desc: plano(a.desc), evidencia: (a.instances || []).slice(0, 10).map(i => `${i.method || ''} ${i.uri}`.trim()).join('\n'), reco: plano(a.solution), refs: [+a.cweid > 0 && `CWE-${a.cweid}`] }))) };
  if (Array.isArray(j.runs)) return { nombre: j.runs[0]?.tool?.driver?.name || 'SARIF', hallazgos: j.runs.flatMap(r => { const D = r.tool?.driver || {}, reg = new Map([...(D.rules || []), ...(r.tool?.extensions || []).flatMap(e => e.rules || [])].map(x => [x.id, x]));
    return (r.results || []).map(x => { const g = reg.get(x.ruleId) || {}, p = x.locations?.[0]?.physicalLocation, n = parseFloat(g.properties?.['security-severity']); return hallazgo(g.shortDescription?.text || x.ruleId || 'Hallazgo', n ? porCvss(n) : niv(x.level || g.defaultConfiguration?.level || 'warning'), p ? `${p.artifactLocation?.uri || ''}${p.region?.startLine ? ':' + p.region.startLine : ''}` : '', D.name || 'SARIF', { desc: x.message?.text, evidencia: p?.region?.snippet?.text, reco: g.help?.text, refs: [g.helpUri, ...(g.properties?.tags || []).filter(t => /CWE-\d+/i.test(t)).map(t => t.match(/CWE-\d+/i)[0].toUpperCase())] }); }); }) };
  throw Error('No reconozco este formato');
}
// Correlador propio: cruza un producto y versión con las fallas que el portal ya descarga
// (CISA KEV = bajo ataque, CVE críticos recientes con EPSS, y avisos de fabricantes).
// No es una base completa de CVE: prioriza lo explotado y lo reciente. Confirma siempre la versión.
const _normTok = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const verCmp = (a, b) => { const pa = String(a).split(/[^0-9]+/).filter(Boolean).map(Number), pb = String(b).split(/[^0-9]+/).filter(Boolean).map(Number); for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y ? -1 : 1; } return 0; };
const enRango = (ver, r) => {
  if (!ver) return null;
  if (r.v) return verCmp(ver, r.v) === 0;
  if (r.vsi == null && r.vse == null && r.vei == null && r.vee == null) return null;
  let ok = true;
  if (r.vsi != null) ok = ok && verCmp(ver, r.vsi) >= 0;
  if (r.vse != null) ok = ok && verCmp(ver, r.vse) > 0;
  if (r.vei != null) ok = ok && verCmp(ver, r.vei) <= 0;
  if (r.vee != null) ok = ok && verCmp(ver, r.vee) < 0;
  return ok;
};
// 'confirmado' si la versión entra en algún rango afectado del producto; 'descartado' si hay rangos del producto y en ninguno entra; null si no se puede decidir.
function estadoVersion(c, producto, ver) {
  if (!ver || !c.rangos) return null;
  const pt = _normTok(producto);
  const rel = c.rangos.filter(r => { const rp = _normTok(r.p); return rp && (rp.includes(pt) || pt.includes(rp)); });
  if (!rel.length) return null;
  let decide = false, dentro = false;
  for (const r of rel) { const e = enRango(ver, r); if (e === true) dentro = true; if (e !== null) decide = true; }
  return dentro ? 'confirmado' : (decide ? 'descartado' : null);
}
function correlaciona(producto, version, feeds = {}) {
  const term = String(producto || '').trim().toLowerCase();
  if (term.length < 3) return { hallazgos: [], nota: 'Escribe al menos 3 letras del producto.' };
  const ver = String(version || '').trim();
  const kev = feeds.explotadas || [], crit = feeds.criticas || [], epss = feeds.epss || {}, fab = feeds.fabricantes || [];
  const hay = t => String(t || '').toLowerCase().includes(term);
  const pct = id => epss[id] != null ? ` Probabilidad de ataque: ${(epss[id] * 100).toFixed(1)} %.` : '';
  const conf = t => ver && String(t || '').toLowerCase().includes(ver.toLowerCase())
    ? `Confianza alta: la versión ${ver} aparece en el aviso.`
    : (ver ? `Confianza media: coincide el producto; confirma si la versión ${ver} está afectada.` : 'Confianza media: coincide el producto; indica la versión para afinar.');
  const vistos = new Set(), R = [];
  for (const k of kev) { const t = `${k.marca} ${k.producto} ${k.nombre} ${k.resumen}`; if (!hay(t) || vistos.has(k.id)) continue; vistos.add(k.id);
    R.push(hallazgo(`Bajo ataque activo: ${k.marca} ${k.producto}`.trim(), 'Crítica', `${producto}${ver ? ' ' + ver : ''}`, 'Correlación',
      { desc: `${k.nombre}. Está en el catálogo de vulnerabilidades explotadas de CISA: hay ataques reales.${k.ransomware ? ' Usada por ransomware.' : ''}`,
        evidencia: `${k.id} — Bajo ataque activo (CISA KEV).${pct(k.id)}\n${conf(t)}`,
        reco: 'Actualiza o aplica el parche cuanto antes; es prioridad máxima.', refs: [`https://nvd.nist.gov/vuln/detail/${k.id}`] })); }
  for (const c of crit) {
    if (vistos.has(c.id)) continue;
    const ev = estadoVersion(c, producto, ver);
    if (ev === 'descartado') { vistos.add(c.id); continue; } // tu versión no entra en el rango afectado: no se reporta
    if (!hay(`${c.resumen}`) && ev !== 'confirmado') continue;
    vistos.add(c.id);
    const confTxt = ev === 'confirmado' ? `Confirmado por versión: ${ver} está dentro del rango afectado por ${c.id}.` : conf(c.resumen);
    R.push(hallazgo(ev === 'confirmado' ? `CVE que afecta a tu versión de ${producto}` : `CVE crítico que menciona ${producto}`, porCvss(c.cvss || 9), `${producto}${ver ? ' ' + ver : ''}`, 'Correlación',
      { desc: c.resumen, evidencia: `${c.id} — CVSS ${c.cvss ?? '?'}, publicado ${c.publicada || ''}.${pct(c.id)}\n${confTxt}`,
        reco: ev === 'confirmado' ? 'Tu versión está en el rango afectado: actualiza cuanto antes.' : 'Revisa si tu versión está afectada y actualiza.', refs: [`https://nvd.nist.gov/vuln/detail/${c.id}`] })); }
  for (const a of fab) { const t = `${a.marca} ${a.titulo} ${a.resumen}`; if (!hay(t)) continue;
    R.push(hallazgo(`Aviso de fabricante: ${a.marca}`, 'Informativa', producto, 'Correlación',
      { desc: a.titulo, evidencia: `${a.resumen || ''}\n${conf(t)}`.trim(), reco: 'Lee el aviso del fabricante y aplica lo que corresponda.', refs: [a.enlace].filter(Boolean) }));
    if (R.filter(x => x.titulo.startsWith('Aviso de fabricante')).length >= 10) break; }
  const orden = R.sort((x, y) => SEV.indexOf(x.sev) - SEV.indexOf(y.sev)).slice(0, 100);
  return { hallazgos: orden, nota: orden.length ? '' : `No hay coincidencias en las fuentes actuales del portal para «${producto}». Eso no descarta que existan fallas: estas fuentes cubren lo explotado y lo reciente, no todo el histórico.` };
}

function correo(raw) {
  raw = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const corte = raw.indexOf('\n\n'), cab = corte >= 0 ? raw.slice(0, corte) : raw, cuerpo = corte >= 0 ? raw.slice(corte + 2) : '';
  const H = [];
  for (const ln of cab.split('\n')) { if (/^[ \t]/.test(ln) && H.length) H[H.length - 1][1] += ' ' + ln.trim(); else { const m = ln.match(/^([!-9;-~]+):\s?(.*)$/); if (m) H.push([m[1], m[2]]); } }
  const get = n => H.filter(h => h[0].toLowerCase() === n.toLowerCase()).map(h => h[1]);
  const g1 = n => get(n)[0] || '';
  const dominio = s => { const m = String(s).match(/@([A-Za-z0-9.\-]+)/); return m ? m[1].toLowerCase().replace(/[>)\].\s]+$/, '') : ''; };
  const reg = s => (s || '').toLowerCase().split('.').slice(-2).join('.');
  const R = [], add = (t, s, x) => R.push(hallazgo(t, s, '', 'Análisis de correo', x));
  const from = g1('From'), replyTo = g1('Reply-To'), rpath = g1('Return-Path'), subject = g1('Subject'), fecha = g1('Date');
  const auth = (get('Authentication-Results').join(' ') + ' ' + get('Received-SPF').join(' ') + ' ' + g1('ARC-Authentication-Results')).trim();
  const dFrom = dominio(from), dReply = dominio(replyTo), dRet = dominio(rpath);
  const estado = re => { const m = auth.match(re); return m ? m[1].toLowerCase() : ''; };
  const spf = estado(/spf=(\w+)/i), dkim = estado(/dkim=(\w+)/i), dmarc = estado(/dmarc=(\w+)/i);
  if (!auth) add('No se pudo verificar la autenticación del correo', 'Informativa', { desc: 'El correo no trae resultados de SPF, DKIM ni DMARC en las cabeceras. Sin eso no se puede confirmar quién lo envió.', reco: 'Pega la cabecera completa (en Gmail: «Mostrar original»; en Outlook: «Ver origen del mensaje»).' });
  else for (const [n, v] of [['SPF', spf], ['DKIM', dkim], ['DMARC', dmarc]]) {
    if (!v) continue;
    if (v === 'pass') add(`${n}: pasa`, 'Informativa', { evidencia: `${n}=${v}` });
    else add(`${n} no pasa (${v})`, n === 'DMARC' || v === 'fail' ? 'Alta' : 'Media', { desc: n === 'SPF' ? 'El servidor que lo envió no está autorizado por el dominio del remitente.' : n === 'DKIM' ? 'La firma del mensaje no es válida o falta: pudo ser alterado o falsificado.' : 'No cumple la política del dominio (DMARC): señal fuerte de suplantación.', evidencia: `${n}=${v}`, reco: 'Trátalo como posible suplantación: no confíes en el remitente.' });
  }
  if (dFrom && dRet && reg(dFrom) !== reg(dRet)) add('El «De» no coincide con el «Return-Path»', 'Media', { desc: `Dice venir de ${dFrom} pero la ruta de retorno es ${dRet}. Pasa en correo masivo legítimo, pero también en suplantación.`, evidencia: `De: ${dFrom} · Return-Path: ${dRet}`, reco: 'Confírmalo con SPF/DKIM y el contexto.' });
  if (dFrom && dReply && reg(dFrom) !== reg(dReply)) add('«Responder a» apunta a otro dominio', 'Media', { desc: `Si respondes, iría a ${dReply}, no a ${dFrom}. Truco típico para desviar las respuestas.`, evidencia: `De: ${dFrom} · Responder a: ${dReply}`, reco: 'No respondas sin verificar por otro canal.' });
  const disp = ((from.match(/^(.*?)</) || [])[1] || '').trim(), mDom = disp.match(/([a-z0-9\-]+\.[a-z]{2,})/i);
  if (mDom && dFrom && reg(mDom[1].toLowerCase()) !== reg(dFrom)) add('El nombre mostrado simula otro dominio', 'Alta', { desc: `Se muestra como «${disp}» (sugiere ${mDom[1]}), pero el correo real sale de ${dFrom}.`, evidencia: `${disp} <…@${dFrom}>`, reco: 'Suplantación probable: fíjate en la dirección real, no en el nombre.' });
  const recv = get('Received'), ipm = (recv[recv.length - 1] || recv[0] || '').match(/\[?(\d{1,3}(?:\.\d{1,3}){3})\]?/);
  if (ipm) add('IP de origen del correo', 'Informativa', { desc: 'Primera IP de la cadena de envío. Puedes cruzarla en la lista negra o en VirusTotal.', evidencia: ipm[1] });
  const urls = [...new Set((cuerpo.match(/https?:\/\/[^\s"'<>)]+/gi) || []).map(u => u.replace(/[.,);]+$/, '')))].slice(0, 40);
  const doms = [...new Set(urls.map(u => { try { return new URL(u).hostname.toLowerCase(); } catch { return ''; } }).filter(Boolean))];
  const puny = doms.filter(d => /(^|\.)xn--/.test(d)), ipUrl = doms.filter(d => /^\d{1,3}(\.\d{1,3}){3}$/.test(d)), acort = doms.filter(d => /(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rb\.gy|rebrand\.ly)$/.test(d));
  if (urls.length) add(`${urls.length} ${urls.length === 1 ? 'enlace' : 'enlaces'} en el mensaje`, 'Informativa', { desc: 'Dominios: ' + doms.slice(0, 12).join(', '), evidencia: urls.slice(0, 15).map(u => u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]')).join('\n'), reco: 'Analiza los sospechosos en el Sandbox (urlscan) antes de abrirlos.' });
  if (puny.length) add('Enlace con dominio disfrazado (punycode)', 'Alta', { desc: 'Un dominio «xn--» puede imitar letras de otro (por ejemplo una «a» cirílica en paypal).', evidencia: puny.join(', '), reco: 'No lo abras: verifícalo en el Sandbox.' });
  if (ipUrl.length) add('Enlace que apunta a una IP, no a un dominio', 'Media', { desc: 'Los sitios legítimos casi nunca enlazan a una IP directa.', evidencia: ipUrl.join(', ') });
  if (acort.length) add('Enlace acortado', 'Media', { desc: 'Oculta el destino real.', evidencia: acort.join(', '), reco: 'Expándelo antes de confiar.' });
  const orden = R.sort((a, b) => SEV.indexOf(a.sev) - SEV.indexOf(b.sev));
  const graves = orden.filter(h => h.sev === 'Alta' || h.sev === 'Crítica').length, medios = orden.filter(h => h.sev === 'Media').length;
  const resumen = !cab.trim() ? 'Pega la cabecera del correo para analizarlo.' : graves ? 'Señales fuertes de phishing: desconfía.' : medios ? 'Hay señales que conviene revisar antes de confiar.' : auth ? 'Sin señales claras de engaño. Eso no garantiza que sea seguro.' : 'No se pudo verificar: pega la cabecera completa.';
  return { resumen, de: from || '—', asunto: subject || '—', fecha: fecha || '—', spf, dkim, dmarc, hallazgos: orden };
}

return { SEV, RIESGO, puertoExpuesto, cabeceras, hallazgo, porCvss, correlaciona, verCmp, enRango, estadoVersion, REGLAS, sirve, MANIF, codigo, dependencias, deOsv, api, correo, importa, tapa };
})();
if (typeof module !== 'undefined') module.exports = Motor;
