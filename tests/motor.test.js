const M = require('../portal/motor.js'), t = require('node:test'), a = require('node:assert');
const ids = (ruta, texto) => M.codigo([{ ruta, texto }]).map(h => h.regla);
const MALO = [['a.js', 'db.query("SELECT * FROM u WHERE id=" + req.query.id)', 'sql-js'], ['a.js', 'db.query(`select * from u where id=${id}`)', 'sql-js'], ['a.py', 'cur.execute(f"SELECT * FROM u WHERE id={x}")', 'sql-py'], ['a.php', '$q = "SELECT * FROM u WHERE id=" . $_GET["id"];', 'sql-php'], ['A.java', 'st.executeQuery("SELECT * FROM u WHERE id=" + id);', 'sql-java'],
  ['a.js', 'exec(`ping ${h}`)', 'cmd-js'], ['a.py', 'os.system("ping " + h)', 'cmd-py'], ['a.py', 'subprocess.run(c, shell=True)', 'cmd-py'], ['a.php', 'system($_GET["c"]);', 'cmd-php'], ['a.js', 'eval(x)', 'eval-js'], ['a.py', 'eval(x)', 'eval-py'], ['a.js', 'el.innerHTML = dato;', 'xss-js'], ['a.php', 'echo $_GET["n"];', 'xss-php'],
  ['a.py', 'pickle.loads(d)', 'deser-py'], ['a.py', 'yaml.load(f)', 'deser-py'], ['a.js', 'res.sendFile(req.query.f)', 'ruta'], ['a.py', 'requests.get(request.args["u"])', 'ssrf'], ['a.py', 'hashlib.md5(p)', 'hash'], ['a.js', 'const token = Math.random()', 'azar'], ['a.py', 'requests.get(u, verify=False)', 'tls'], ['a.js', 'cors({ origin: "*" })', 'cors'], ['s.py', 'DEBUG = True', 'debug'],
  ['c.yml', 'k: AKIAABCDEFGHIJKLMNOP', 'k-aws'], ['a.js', 'const password = "Sup3rClave99"', 'k-pass'], ['.env', 'DB=postgres://admin:clave123@db/x', 'k-url'], ['Dockerfile', 'FROM node:latest', 'docker-root']];
const BUENO = [['a.js', 'db.query("SELECT * FROM u WHERE id=?", [id])'], ['a.py', 'cur.execute("SELECT * FROM u WHERE id=%s", (x,))'], ['a.js', 'el.textContent = dato;'], ['a.js', 'el.innerHTML = "";'], ['a.py', 'yaml.load(f, Loader=yaml.SafeLoader)'], ['a.js', 'const password = process.env.PASSWORD'], ['a.js', '// eval(x)'], ['a.py', 'model.eval()'], ['a.js', 'regex.exec(texto)'], ['a.php', 'echo htmlspecialchars($_GET["n"]);'], ['node_modules/a.js', 'eval(x)'], ['a.js', 'const password = "example-password"']];
t('detecta código inseguro', () => { for (const [r, c, id] of MALO) a.ok(ids(r, c).includes(id), `${id}: ${c}`); });
t('no marca código correcto', () => { for (const [r, c] of BUENO) a.deepEqual(ids(r, c), [], c); });
t('nunca guarda el secreto completo', () => { const h = M.codigo([{ ruta: 'a.js', texto: 'const password = "Sup3rClave99"\nx = "AKIAABCDEFGHIJKLMNOP"' }]); a.equal(h.length, 2); a.ok(!JSON.stringify(h).includes('Sup3rClave99') && !JSON.stringify(h).includes('AKIAABCDEFGHIJKLMNOP')); });
t('tapa la clave en todos los hallazgos de la línea y agrupa librerías', () => {
  a.ok(!JSON.stringify(M.codigo([{ ruta: 'a.js', texto: 'q("SELECT * FROM u WHERE id=" + x); const password = "Sup3rClave99"' }])).includes('Sup3rClave99'));
  const h = M.deOsv({ name: 'l', version: '1.0.0', ecosystem: 'npm', ruta: 'r' }, [{ id: 'A', database_specific: { severity: 'LOW' } }, { id: 'B', aliases: ['CVE-2021-1'], database_specific: { severity: 'HIGH' } }]); a.equal(h.sev, 'Alta'); a.ok(h.desc.includes('A (Baja)') && h.refs.includes('CVE-2021-1')); });
t('lee dependencias', () => { const d = M.dependencias([{ ruta: 'package-lock.json', texto: '{"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"},"node_modules/a/node_modules/@b/c":{"version":"1.0.0"}}}' }, { ruta: 'requirements.txt', texto: 'django==3.2.1\nflask>=1\n' }, { ruta: 'go.mod', texto: 'require (\n\tgithub.com/x/y v1.2.3\n)' }, { ruta: 'pom.xml', texto: '<dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.2</version></dependency><dependency><groupId>g</groupId><artifactId>b</artifactId><version>${v}</version></dependency>' }]).map(x => `${x.ecosystem}:${x.name}@${x.version}`); a.deepEqual(d, ['npm:lodash@4.17.15', 'npm:@b/c@1.0.0', 'PyPI:django@3.2.1', 'Go:github.com/x/y@1.2.3', 'Maven:g:a@1.2']); });
t('revisa OpenAPI', () => {
  const r = M.api({ openapi: '3.0.0', info: { title: 'T' }, servers: [{ url: 'http://api.example.com' }], components: { securitySchemes: { k: { type: 'apiKey', in: 'query', name: 'k' } }, schemas: { U: { type: 'object', properties: { password: { type: 'string' }, hijo: { $ref: '#/components/schemas/U' } } }, N: { properties: { role: { type: 'string' } } } } },
    paths: { '/users': { get: { security: [{ k: [] }], responses: { 200: { content: { 'application/json': { schema: { type: 'array', items: { $ref: '#/components/schemas/U' } } } } } } }, post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/N' } } } }, responses: {} } }, '/users/{userId}': { get: { security: [{ k: [] }], parameters: [{ in: 'path', name: 'userId' }], responses: { 429: {} } } }, '/admin/x': { delete: { responses: {} } } } });
  const T = r.hallazgos.map(h => h.titulo).join('|'); a.equal(r.total, 4);
  for (const x of ['sin cifrar', 'viaja en la dirección', 'cambia datos sin autenticación', 'BOLA', 'administrativa', 'datos sensibles', 'sin límite', 'límite de peticiones', 'campos protegidos']) a.ok(T.includes(x), x);
  a.throws(() => M.api({ a: 1 })); });
t('importa ZAP, SARIF y Nuclei', () => { global.DOMParser = class { parseFromString(s) { return { querySelectorAll: () => [], body: { textContent: s } }; } };
  a.deepEqual(M.importa('{"site":[{"@name":"http://x","alerts":[{"name":"XSS","riskcode":"3","desc":"d","solution":"s","cweid":"79","instances":[{"uri":"http://x/a","method":"GET"}]}]}]}').hallazgos.map(h => [h.titulo, h.sev, h.activo, h.refs[0]]), [['XSS', 'Alta', 'http://x', 'CWE-79']]);
  const s = M.importa(JSON.stringify({ runs: [{ tool: { driver: { name: 'Semgrep', rules: [{ id: 'r', shortDescription: { text: 'T' }, properties: { 'security-severity': '9.1' } }] } }, results: [{ ruleId: 'r', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py' }, region: { startLine: 3 } } }] }] }] })); a.deepEqual([s.nombre, s.hallazgos[0].sev, s.hallazgos[0].activo], ['Semgrep', 'Crítica', 'a.py:3']);
  a.equal(M.importa('{"template-id":"x","host":"h","info":{"name":"N","severity":"high","classification":{"cve-id":["cve-2021-1"]}}}\n{"template-id":"y","host":"h","info":{"name":"M","severity":"low"}}').hallazgos.length, 2);
  a.throws(() => M.importa('hola')); a.throws(() => M.importa('{"a":1}')); });

t('correlaciona cruza producto con KEV, criticas y fabricantes', () => {
  const feeds = {
    explotadas: [{ id: 'CVE-2026-0001', marca: 'Apache', producto: 'HTTP Server', nombre: 'Apache HTTP Server path traversal', resumen: 'Apache httpd 2.4.49 path traversal', ransomware: true }],
    criticas: [{ id: 'CVE-2026-0002', cvss: 9.8, publicada: '2026-12-01', resumen: 'Problema en Apache Tomcat' }],
    epss: { 'CVE-2026-0001': 0.9 },
    fabricantes: [{ marca: 'Red Hat', titulo: 'Apache update', resumen: 'Parche para Apache', enlace: 'https://x' }],
  };
  const r = M.correlaciona('Apache', '2.4.49', feeds);
  const ids = r.hallazgos.map(h => h.evidencia);
  a.equal(r.hallazgos[0].sev, 'Crítica');
  a.ok(ids.some(e => e.includes('CVE-2026-0001') && e.includes('Bajo ataque')));
  a.ok(ids.some(e => e.includes('Confianza alta')));   // version 2.4.49 aparece
  a.ok(r.hallazgos.some(h => h.titulo.startsWith('Aviso de fabricante')));
  a.equal(M.correlaciona('ap', '', feeds).hallazgos.length, 0);  // termino muy corto
  a.ok(M.correlaciona('ProductoInexistente', '', feeds).nota.includes('No hay coincidencias'));
});
