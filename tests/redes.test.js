const R = require('../portal/redes.js'), t = require('node:test'), a = require('node:assert');
const n = (d, o) => R.analiza(d, o), tit = r => r.senales.map(s => s.titulo).join('|');
t('lee números como los muestran las redes', () => {
  for (const [x, y] of [['350', 350], ['1.234', 1234], ['1,234', 1234], ['12,5 mil', 12500], ['3.4K', 3400], ['2 M', 2e6], ['1,2 millones', 1.2e6], ['1.234.567', 1234567], ['0', 0], ['', null], ['hola', null], ['1,2', null], ['-5', null]]) a.equal(R.numero(x), y, x); });
t('acepta usuario o dirección del perfil', () => {
  a.deepEqual(R.perfil('@ana.p'), { red: '', usuario: 'ana.p' });
  a.deepEqual(R.perfil('https://www.tiktok.com/@ana?lang=es'), { red: 'TikTok', usuario: 'ana' });
  a.deepEqual(R.perfil('instagram.com/ana/'), { red: 'Instagram', usuario: 'ana' });
  a.deepEqual(R.perfil('https://www.facebook.com/profile.php?id=1000'), { red: 'Facebook', usuario: '1000' }); });
t('saca los enlaces de la biografía sin confundir correos', () => {
  a.deepEqual(R.enlaces('Escribe a ana@correo.com o entra a bit.ly/abc, hxxps://mala[.]top/x.').map(e => e.url), ['http://bit.ly/abc', 'https://mala.top/x']);
  a.deepEqual(R.enlaces('Vivo en Bogotá. Me gusta el cine'), []); });
t('detecta suplantación y no confunde a la cuenta oficial', () => {
  for (const u of ['banc0lombia', 'bancolombla', 'bancolombia_soporte', 'bаncolombia']) { const r = n({ usuario: u, oficial: 'bancolombia' }); a.ok(r.suplanta && r.senales[0].fuerza === 'fuerte', u); a.equal(r.nivel, 'media'); }
  a.deepEqual(n({ usuario: 'Bancolombia', nombre: 'Bancolombia', oficial: '@bancolombia', nombreOficial: 'Bancolombia' }).senales, []);
  a.deepEqual(n({ usuario: 'mariaperez', oficial: 'bancolombia' }).senales, []);
  a.match(tit(n({ usuario: 'nequi.premios' }, { marcas: ['nequi'] })), /nequi/); });
t('una persona real con señales débiles no sale sospechosa', () => {
  a.equal(n({ usuario: 'ana19901234', edad: 'semestre', seguidores: 40, seguidos: 200, publicaciones: 0 }).nivel === 'alta', false);
  a.equal(n({ usuario: 'ana', edad: 'viejo', seguidores: 300, seguidos: 400, publicaciones: 50, bio: 'Mamá y docente' }).nivel, 'baja');
  // todas las débiles juntas nunca llegan a media ni a alta
  a.equal(n({ usuario: 'ana12345', edad: 'semestre', seguidores: 4, seguidos: 9, publicaciones: 0, foto: 'sin', bio: 'WhatsApp', conductas: ['genericos'] }).nivel, 'baja'); });
t('sube el nivel con señales fuertes', () => {
  a.equal(n({ usuario: 'x', conductas: ['pide', 'gancho'] }).nivel, 'alta');
  a.equal(n({ usuario: 'x', enlaces: [{ url: 'http://m.top', ver: 'm', lista: 'Figura', senales: [] }] }).nivel, 'alta');
  a.equal(n({ usuario: 'x', edad: 'mes', seguidores: 50000, seguidos: 10, publicaciones: 2 }).nivel, 'media');
  a.equal(n({ usuario: 'x' }).nivel, 'faltan'); });
