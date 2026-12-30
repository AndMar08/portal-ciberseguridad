// Tu marca: cambia aquí el nombre y los colores. Se aplican al portal y a los informes.
const MARCA = {
  nombre: 'Andrés Martínez',
  linea: 'Consultoría en ciberseguridad',
  color: '#35d07f',   // acento verde terminal (estilo Matrix). Botones, enlaces activos, títulos del informe
  oscuro: '#060a06',  // bloques oscuros (casi negro)
};
// Elige texto blanco o negro según el que mejor se lea sobre cada color
const tintaSobre = c => { const [r, g, b] = [1, 3, 5].map(i => { const v = parseInt(c.slice(i, i + 2), 16) / 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); const l = .2126 * r + .7152 * g + .0722 * b; return 1.05 / (l + .05) >= 4 ? '#fff' : '#111'; };
for (const [k, v] of [['--marca', MARCA.color], ['--sobre-marca', tintaSobre(MARCA.color)], ['--oscuro', MARCA.oscuro]]) document.documentElement.style.setProperty(k, v);
document.querySelectorAll('[data-marca]').forEach(e => { e.textContent = MARCA[e.dataset.marca]; });
