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
    const af = h.activoFull || h.activo || '';
    const m = String(af).match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/), ip = m ? m[1] : '', puerto = (m && m[2]) ? m[2] : (String(af).match(/:(\d+)\b/) || [])[1] || '';
    const url = /^https?:\/\//i.test(af) ? af : '';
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
    const fuente = orden(window.consolida(p.hallazgos.filter(h => h.estado !== 'Falso positivo' && !esRevisar(h) && incluido(h))));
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

    // Vista EGTF.20: vista presentable para el cliente (subconjunto de columnas, nivel en texto del formato)
    const NIVEL = { 'Crítica': 'Crítico', 'Alta': 'Alto', 'Media': 'Medio', 'Baja': 'Bajo', 'Informativa': 'Informativo' };
    const vistaCols = ['No.', 'Código CVE', 'Nivel de Riesgo', 'Nombre Activo / IP', 'Estado', 'Nombre de la Vulnerabilidad', 'Dueño del Activo', 'Responsable Remediación', 'Resumen', 'Remediación'];
    const vistaFilas = filas.map(r => [r[0], r[13] || 'No aplica', NIVEL[r[15]] || r[15], r[4] || r[3] || '', r[18], r[10], r[27] || '', r[20] || '', r[11], r[12]]);
    const vista = [['VISTA EGTF.20 — PRESENTACIÓN DE RESULTADOS'], ['Proyecto: ' + (p.nombre || '') + ' · ' + (MARCA.nombre || '')], ['Hoja de presentación; los datos se toman de la hoja Vulnerabilidades.'], [], vistaCols, ...vistaFilas];
    const wsV = XLSX.utils.aoa_to_sheet(vista); wsV['!merges'] = [{ s: { r: 0, c: 0 }, e: { r: 0, c: 9 } }]; wsV['!cols'] = vistaCols.map((h, i) => ({ wch: [5, 8, 9].includes(i) ? 40 : Math.max(12, h.length + 2) })); wsV['!freeze'] = { xSplit: 0, ySplit: 5 };
    XLSX.utils.book_append_sheet(wb, wsV, 'Vista EGTF.20');

    // Tabla Dinámica: cuadros cruzados (activo × nivel, estado × nivel)
    const NIV = ['Crítica', 'Alta', 'Media', 'Baja', 'Informativa'];
    const cruza = (idx, etq) => {
      const claves = [...new Set(filas.map(r => r[idx] || '(sin dato)'))].sort();
      const enc = [etq, ...NIV.map(s => NIVEL[s]), 'Total'];
      const cuerpo = claves.map(k => { const sub = filas.filter(r => (r[idx] || '(sin dato)') === k); return [k, ...NIV.map(s => sub.filter(r => r[15] === s).length), sub.length]; });
      const totalFila = ['Total general', ...NIV.map(s => filas.filter(r => r[15] === s).length), filas.length];
      return [[etq + ' por nivel de riesgo'], enc, ...cuerpo, totalFila, []];
    };
    const dinamica = [['TABLAS DINÁMICAS DE SEGUIMIENTO'], ['Cuadros cruzados listos; en Excel puedes graficarlos o convertirlos en tabla dinámica.'], [],
      ...cruza(4, 'Activo'), ...cruza(18, 'Estado'), ...cruza(2, 'Vector')];
    const wsD = XLSX.utils.aoa_to_sheet(dinamica); wsD['!cols'] = [{ wch: 34 }, ...Array(6).fill({ wch: 12 })];
    XLSX.utils.book_append_sheet(wb, wsD, 'Tabla Dinámica');

    // Proyección: parámetros de SLA + fechas límite próximas y vencidas
    const limites = filas.filter(r => r[18] === 'Abierta' && r[30]);
    const porMes = cuenta(limites.map(r => [r[30].slice(0, 7)]), 0);
    const en = dias => limites.filter(r => { const d = (new Date(r[30]) - hoy) / 864e5; return d >= 0 && d <= dias; }).length;
    const proy = [['PROYECCIÓN DE REMEDIACIÓN (según SLA)'], ['Supuesto: SLA de referencia por nivel. Ajusta los días al acuerdo con cada cliente.'], [],
      ['Nivel de Riesgo', 'SLA (días)'], ...Object.entries(SLA).map(([k, v]) => [k, v]), [],
      ['Situación de las remediaciones abiertas', 'Cantidad'],
      ['Vencidas (fecha límite ya pasó)', vencidas],
      ['Vencen en los próximos 7 días', en(7)],
      ['Vencen en los próximos 30 días', en(30)],
      ['Abiertas con fecha límite', limites.length], [],
      ['Fecha límite por mes (AAAA-MM)', 'Cantidad'], ...porMes];
    const wsP = XLSX.utils.aoa_to_sheet(proy); wsP['!cols'] = [{ wch: 40 }, { wch: 14 }];
    XLSX.utils.book_append_sheet(wb, wsP, 'Proyección');

    // Base Analítica: espejo plano de todas las columnas (para tablas dinámicas propias)
    const base = [['BASE ANALÍTICA — ESPEJO PLANO DE LA HOJA VULNERABILIDADES'], ['Una fila por hallazgo, sin encabezados combinados; úsala como origen de tablas dinámicas.'], [], COLS, ...filas];
    const wsB = XLSX.utils.aoa_to_sheet(base); wsB['!cols'] = COLS.map(h => ({ wch: Math.min(26, Math.max(10, h.length + 2)) })); wsB['!freeze'] = { xSplit: 0, ySplit: 4 };
    XLSX.utils.book_append_sheet(wb, wsB, 'Base Analítica');

    // Mapeo de Campos: trazabilidad entre la Vista EGTF.20 y el origen (hallazgos del portal)
    const mapeo = [['MAPEO DE CAMPOS ENTRE LA VISTA EGTF.20 Y EL ORIGEN'], ['Trazabilidad campo a campo (origen: hallazgos del proyecto).'], [],
      ['#', 'Campo del formato EGTF.20', 'Campo origen (hallazgo del portal)', 'Regla de transformación'],
      [1, 'No.', 'ID', 'Número consecutivo asignado automáticamente.'],
      [2, 'Código CVE', 'Referencias CVE del hallazgo', 'Traslado directo; si no hay CVE se escribe «No aplica».'],
      [3, 'Nivel de Riesgo', 'Severidad', 'Crítica→Crítico, Alta→Alto, Media→Medio, Baja→Bajo, Informativa→Informativo.'],
      [4, 'Nombre Activo / IP', 'Activo (donde se encontró)', 'Se usa el nombre del activo; si no hay, la IP detectada.'],
      [5, 'Estado', 'Estado del hallazgo', 'Por confirmar/Confirmado→Abierta, Remediado→Remediada, Falso positivo→Aceptada.'],
      [6, 'Nombre de la Vulnerabilidad', 'Título del hallazgo', 'Traslado directo.'],
      [7, 'Dueño del Activo', 'Dueño del activo', 'Lo completa el analista (no lo entrega la herramienta).'],
      [8, 'Responsable Remediación', 'Responsable de cierre', 'Lo completa el analista.'],
      [9, 'Resumen', 'Detalle de la vulnerabilidad', 'Descripción técnica del hallazgo.'],
      [10, 'Remediación', 'Recomendación', 'Acción recomendada por la herramienta o el analista.']];
    const wsM = XLSX.utils.aoa_to_sheet(mapeo); wsM['!cols'] = [{ wch: 4 }, { wch: 28 }, { wch: 28 }, { wch: 60 }];
    XLSX.utils.book_append_sheet(wb, wsM, 'Mapeo de Campos');

    // Procedimiento
    XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(PROCEDIMIENTO.map(t => [t])), 'Procedimiento');
    return wb;
  }

  let cargando = null;
  function cargaXLSX() {
    if (window.XLSX) return Promise.resolve(window.XLSX);
    if (cargando) return cargando;
    cargando = new Promise((ok, mal) => { const s = document.createElement('script'); s.src = 'lib/xlsx.mini.min.js?v=d1230c'; s.onload = () => ok(window.XLSX); s.onerror = () => mal(new Error('No se pudo cargar el generador de Excel.')); document.head.appendChild(s); });
    return cargando;
  }
  const E = s => String(s ?? '').replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  window.matrizPreviewHtml = () => {
    const p = pro(); if (!p) return '<p>No hay proyecto.</p>';
    const filas = orden(window.consolida(p.hallazgos.filter(h => h.estado !== 'Falso positivo' && !esRevisar(h) && incluido(h)))).map(mapFila);
    const sev = s => filas.filter(r => r[15] === s).length;
    const vista = [0, 4, 10, 15, 18, 13, 29, 30]; // ID, Activo, Vulnerabilidad, Severidad, Estado, CVE, SLA, Fecha límite
    const cab = vista.map(i => `<th>${E(COLS[i])}</th>`).join('');
    const cuerpo = filas.slice(0, 15).map(r => `<tr>${vista.map(i => `<td>${E(r[i])}</td>`).join('')}</tr>`).join('');
    return `<h1>Matriz de vulnerabilidades</h1><p><b>${E(p.nombre)}</b> · ${filas.length} registros</p>
      <table><tbody><tr><th>Total</th><td>${filas.length}</td><th>Críticas</th><td>${sev('Crítica')}</td><th>Altas</th><td>${sev('Alta')}</td><th>Medias</th><td>${sev('Media')}</td><th>Bajas</th><td>${sev('Baja')}</td></tr></tbody></table>
      <p class="nota">Vista previa de 8 de las 30 columnas y de los primeros 15 registros. El Excel incluye las 11 hojas del formato: Vulnerabilidades, Tablero, Resumen, Datos, Instructivo, Vista EGTF.20, Tabla Dinámica, Proyección, Base Analítica, Mapeo de Campos y Procedimiento.</p>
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
