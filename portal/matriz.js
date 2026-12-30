// Matriz de vulnerabilidades en Excel (.xlsx) de verdad: varias hojas, encabezados
// combinados y resumen, alimentada desde los hallazgos del proyecto y, si quieres,
// desde los avisos de fabricantes de tus tecnologías. Replica la estructura del
// formato EGTF.20 (sin datos de ningún cliente). SheetJS se carga solo al usarla.
(function () {
  const GRUPOS = [
    ['IDENTIFICACIÓN', ['ID', 'Fecha de identificación', 'Vector (Interno/Externo)', 'IP del servicio', 'Nombre del servicio o activo', 'URL del servicio', 'Aplicación', 'Número de puerto', 'Sistema operativo', 'Versión del sistema operativo']],
    ['VALORACIÓN', ['Nombre de la vulnerabilidad', 'Detalle de la vulnerabilidad', 'Remediación / solución', 'CVE (si aplica)', 'Referencias (si aplica)', 'Severidad (industria)', 'Valoración fabricante', 'Valoración propia']],
    ['REMEDIACIÓN', ['Estado de la vulnerabilidad', 'Fuente de identificación', 'Responsable de cierre', 'Plan de acción', 'Fecha de notificación', 'Fecha de remediación', 'Evidencia', 'Observación de seguridad']],
    ['SEGUIMIENTO Y CÁLCULOS', ['Dueño del activo', 'Mes de identificación', 'SLA (días)', 'Fecha límite de remediación']]
  ];
  const COLS = GRUPOS.flatMap(g => g[1]);
  const SLA = { 'Crítica': 7, 'Alta': 15, 'Media': 30, 'Baja': 45, 'Informativa': 60 };
  const ESTADO = { 'Por confirmar': 'Abierta', 'Confirmado': 'Abierta', 'Remediado': 'Remediada', 'Falso positivo': 'Aceptada' };
  const INSTRUCTIVO = [
    ['ID', 'Número único de cada vulnerabilidad, para su trazabilidad.'],
    ['Fecha de identificación', 'Día en que se detectó la vulnerabilidad.'],
    ['Vector (Interno/Externo)', 'Si proviene de la red interna (Interno) o desde Internet (Externo).'],
    ['IP del servicio', 'Dirección IP del activo o servicio afectado.'],
    ['Nombre del servicio o activo', 'Sistema, aplicación o recurso donde se encontró.'],
    ['URL del servicio', 'Dirección web asociada, si aplica.'],
    ['Aplicación', 'Nombre de la aplicación específica afectada.'],
    ['Número de puerto', 'Puerto de red donde se detectó (ej. 443, 80, 22).'],
    ['Sistema operativo', 'Plataforma sobre la que corre el servicio.'],
    ['Versión del sistema operativo', 'Versión exacta, necesaria para validar parches.'],
    ['Nombre de la vulnerabilidad', 'Título o denominación de la vulnerabilidad.'],
    ['Detalle de la vulnerabilidad', 'Descripción técnica del fallo y cómo puede explotarse.'],
    ['Remediación / solución', 'Acción recomendada: parche, configuración o actualización.'],
    ['CVE (si aplica)', 'Código oficial de la base CVE (ej. CVE-2026-2507).'],
    ['Referencias (si aplica)', 'Boletines o enlaces técnicos que la soportan.'],
    ['Severidad (industria)', 'Nivel de riesgo según estándares (CVSS, NIST).'],
    ['Valoración fabricante', 'Severidad según el proveedor del producto.'],
    ['Valoración propia', 'Evaluación interna del impacto en el contexto del cliente.'],
    ['Estado de la vulnerabilidad', 'Abierta, Remediada o Aceptada.'],
    ['Fuente de identificación', 'Herramienta o proceso que la detectó.'],
    ['Responsable de cierre', 'Persona o área encargada de remediar.'],
    ['Plan de acción', 'Estrategia: en proceso, remediada o reasignada.'],
    ['Fecha de notificación', 'Día en que se informó oficialmente.'],
    ['Fecha de remediación', 'Día en que se aplicó la solución.'],
    ['Evidencia', 'Prueba documental o técnica (captura, reporte, log).'],
    ['Observación de seguridad', 'Comentarios adicionales del área de seguridad.'],
    ['Dueño del activo', 'Área o responsable del activo afectado.'],
    ['Mes de identificación', 'Mes (AAAA-MM) para el seguimiento mensual.'],
    ['SLA (días)', 'Plazo objetivo de remediación según la severidad.'],
    ['Fecha límite de remediación', 'Fecha de identificación + SLA.']
  ];
  const PROCEDIMIENTO = [
    'PROCEDIMIENTO DE PRUEBAS Y REMEDIACIÓN DE VULNERABILIDADES TÉCNICAS',
    'Formato de registro alineado con OWASP, CVSS 3.1 e ISO/IEC 27001:2022 (A.8.8).',
    '',
    '1. Alcance y autorización. Antes de iniciar, se define el alcance (caja negra, gris o blanca) y se cuenta con autorización por escrito del responsable de los activos.',
    '2. Identificación. Se ejecutan las pruebas autorizadas (reconocimiento, enumeración, escaneo). Cada hallazgo se registra en la hoja "Vulnerabilidades" con su evidencia.',
    '3. Valoración. Se asigna severidad según la industria (CVSS), la del fabricante y la valoración propia según el impacto en el contexto del cliente.',
    '4. Remediación. Se define responsable, plan de acción y SLA según severidad (Crítica 7 días, Alta 15, Media 30, Baja 45).',
    '5. Verificación y cierre. Al aplicar la solución se registra la fecha de remediación y la evidencia; el estado pasa a Remediada. Si el riesgo se asume, pasa a Aceptada con justificación.',
    '6. Seguimiento. El Tablero y el Resumen muestran el avance: % de remediación, vencidas de SLA y gestión mensual.'
  ];

  const mapFila = (h, i) => {
    const m = String(h.activo || '').match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/), ip = m ? m[1] : '', puerto = m && m[2] ? m[2] : '';
    const url = /^https?:\/\//i.test(h.activo || '') ? h.activo : '';
    const cve = (h.refs || []).filter(r => /^CVE-\d/i.test(r)).join(' ');
    const refs = (h.refs || []).filter(r => !/^CVE-\d/i.test(r)).join(' ');
    const vector = ip ? (esPrivada(ip) ? 'Interno' : 'Externo') : (h.origen === 'Red local' ? 'Interno' : '');
    const f = (h.fecha || '').slice(0, 10);
    const sla = SLA[h.sev] ?? 30;
    let limite = '';
    if (f) { const d = new Date(f); d.setDate(d.getDate() + sla); limite = d.toISOString().slice(0, 10); }
    return [i + 1, f, vector, ip, h.activo || '', url, '', puerto, '', '',
      h.titulo || '', h.desc || '', h.reco || '', cve, refs, h.sev || '', '', h.sev || '',
      ESTADO[h.estado] || 'Abierta', h.origen || '', '', h.plan || '', '', '', String(h.evidencia || '').replace(/[\r\n]+/g, ' '), h.obs || '',
      '', f.slice(0, 7), sla, limite];
  };

  function cuenta(filas, idx) { const m = {}; filas.forEach(r => { const k = r[idx] || '(sin dato)'; m[k] = (m[k] || 0) + 1; }); return Object.entries(m).sort((a, b) => b[1] - a[1]); }

  function construye(XLSX) {
    const p = pro(); if (!p) return null;
    const fuente = orden(p.hallazgos);
    const filas = fuente.map(mapFila);
    const wb = XLSX.utils.book_new();

    // Hoja Vulnerabilidades: encabezado de grupos + columnas + datos
    const grupoRow = []; GRUPOS.forEach(g => { grupoRow.push(g[0]); for (let k = 1; k < g[1].length; k++) grupoRow.push(''); });
    const aoa = [['MATRIZ DE REGISTRO DE PRUEBAS Y REMEDIACIÓN DE VULNERABILIDADES TÉCNICAS'], [MARCA.nombre || '', 'Proyecto: ' + (p.nombre || '')], [], grupoRow, COLS, ...filas];
    const ws = XLSX.utils.aoa_to_sheet(aoa);
    const merges = [{ s: { r: 0, c: 0 }, e: { r: 0, c: COLS.length - 1 } }];
    let c = 0; GRUPOS.forEach(g => { if (g[1].length > 1) merges.push({ s: { r: 3, c }, e: { r: 3, c: c + g[1].length - 1 } }); c += g[1].length; });
    ws['!merges'] = merges;
    ws['!cols'] = COLS.map((h, i) => ({ wch: [0, 1, 10, 11, 12].includes(i) ? 34 : Math.min(26, Math.max(12, h.length + 2)) }));
    ws['!freeze'] = { xSplit: 0, ySplit: 5 };
    XLSX.utils.book_append_sheet(wb, ws, 'Vulnerabilidades');

    // Tablero
    const sev = s => filas.filter(r => r[15] === s).length;
    const est = s => filas.filter(r => r[18] === s).length;
    const hoy = new Date();
    const vencidas = filas.filter(r => r[18] === 'Abierta' && r[30] && new Date(r[30]) < hoy).length;
    const abiertas = filas.filter(r => r[18] === 'Abierta');
    const diasProm = abiertas.length ? Math.round(abiertas.reduce((a, r) => a + (r[1] ? (hoy - new Date(r[1])) / 864e5 : 0), 0) / abiertas.length) : 0;
    const rem = est('Remediada'), tot = filas.length;
    const tablero = [['TABLERO DE VULNERABILIDADES TÉCNICAS'], ['Consolidado del proyecto: ' + (p.nombre || '')], [],
      ['Total registradas', 'Críticas', 'Altas', 'Medias', 'Bajas', 'Abiertas', 'Remediadas', '% remediación', 'Vencidas SLA', 'Días abiertos (prom.)'],
      [tot, sev('Crítica'), sev('Alta'), sev('Media'), sev('Baja'), est('Abierta'), rem, tot ? Math.round(rem / tot * 100) + '%' : '0%', vencidas, diasProm]];
    const wsT = XLSX.utils.aoa_to_sheet(tablero); wsT['!merges'] = [{ s: { r: 0, c: 0 }, e: { r: 0, c: 9 } }]; wsT['!cols'] = Array(10).fill({ wch: 16 });
    XLSX.utils.book_append_sheet(wb, wsT, 'Tablero');

    // Resumen (reemplaza las tablas dinámicas con conteos listos)
    const bloque = (titulo, idx, etq) => { const res = [[titulo], [etq, 'Cantidad'], ...cuenta(filas, idx), ['Total general', filas.length], []]; return res; };
    const resumen = [['RESUMEN / TABLAS DE SEGUIMIENTO'], ['Conteos listos (en Excel puedes insertar un gráfico sobre cada tabla).'], [],
      ...bloque('Por severidad', 15, 'Severidad'),
      ...bloque('Por estado', 18, 'Estado'),
      ...bloque('Por activo', 4, 'Activo'),
      ...bloque('Por fuente de identificación', 19, 'Fuente'),
      ...bloque('Por vector', 2, 'Vector'),
      ...bloque('Por mes de identificación', 28, 'Mes')];
    const wsR = XLSX.utils.aoa_to_sheet(resumen); wsR['!cols'] = [{ wch: 40 }, { wch: 12 }];
    XLSX.utils.book_append_sheet(wb, wsR, 'Resumen');

    // Datos (listas desplegables)
    const datos = [['Tipo de prueba', 'Vector', 'Estado', 'Severidad'],
      ['Análisis de Vulnerabilidades', 'Interno', 'Abierta', 'Crítica'],
      ['Pentest', 'Externo', 'Remediada', 'Alta'],
      ['Ethical Hacking', '', 'Aceptada', 'Media'],
      ['', '', '', 'Baja'], ['', '', '', 'Informativa']];
    XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(datos), 'Datos');

    // Instructivo
    const inst = [['INSTRUCTIVO DE LA MATRIZ'], ['Campo', 'Descripción / uso'], ...INSTRUCTIVO];
    const wsI = XLSX.utils.aoa_to_sheet(inst); wsI['!cols'] = [{ wch: 34 }, { wch: 70 }]; wsI['!merges'] = [{ s: { r: 0, c: 0 }, e: { r: 0, c: 1 } }];
    XLSX.utils.book_append_sheet(wb, wsI, 'Instructivo');

    // Procedimiento
    XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(PROCEDIMIENTO.map(t => [t])), 'Procedimiento');
    return wb;
  }

  let cargando = null;
  function cargaXLSX() {
    if (window.XLSX) return Promise.resolve(window.XLSX);
    if (cargando) return cargando;
    cargando = new Promise((ok, mal) => { const s = document.createElement('script'); s.src = 'lib/xlsx.mini.min.js?v=d1230b'; s.onload = () => ok(window.XLSX); s.onerror = () => mal(new Error('No se pudo cargar el generador de Excel.')); document.head.appendChild(s); });
    return cargando;
  }
  const E = s => String(s ?? '').replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  window.matrizPreviewHtml = () => {
    const p = pro(); if (!p) return '<p>No hay proyecto.</p>';
    const filas = (orden(p.hallazgos)).map(mapFila);
    const sev = s => filas.filter(r => r[15] === s).length;
    const vista = [0, 4, 10, 15, 18, 13, 29, 30]; // ID, Activo, Vulnerabilidad, Severidad, Estado, CVE, SLA, Fecha límite
    const cab = vista.map(i => `<th>${E(COLS[i])}</th>`).join('');
    const cuerpo = filas.slice(0, 15).map(r => `<tr>${vista.map(i => `<td>${E(r[i])}</td>`).join('')}</tr>`).join('');
    return `<h1>Matriz de vulnerabilidades</h1><p><b>${E(p.nombre)}</b> · ${filas.length} registros</p>
      <table><tbody><tr><th>Total</th><td>${filas.length}</td><th>Críticas</th><td>${sev('Crítica')}</td><th>Altas</th><td>${sev('Alta')}</td><th>Medias</th><td>${sev('Media')}</td><th>Bajas</th><td>${sev('Baja')}</td></tr></tbody></table>
      <p class="nota">Vista previa de 8 de las 30 columnas y de los primeros 15 registros. El Excel incluye todas las columnas y las hojas Tablero, Resumen, Datos, Instructivo y Procedimiento.</p>
      <table><thead><tr>${cab}</tr></thead><tbody>${cuerpo || `<tr><td colspan="${vista.length}">Aún no hay hallazgos. Agrégalos desde el escaneo, la nube o el botón «+ Matriz» de las vulnerabilidades.</td></tr>`}</tbody></table>`;
  };
  window.descargaMatrizXlsx = async (aviso) => {
    try {
      const XLSX = await cargaXLSX();
      const wb = construye(XLSX); if (!wb) { aviso && aviso('No hay proyecto seleccionado.'); return; }
      const nombre = 'matriz-vulnerabilidades-' + (archivo() || 'proyecto') + '.xlsx';
      XLSX.writeFile(wb, nombre);
    } catch (e) { aviso && aviso(e.message || 'No se pudo generar el Excel.'); }
  };
})();
