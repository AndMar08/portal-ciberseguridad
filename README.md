# Portal de ciberseguridad

Panel que se actualiza solo cada 6 horas con:

- **Fallas que se están explotando** (CISA KEV), con etiqueta de posible día cero y de ransomware
- **CVE críticos nuevos** (NVD) y su probabilidad de ataque (EPSS)
- **Avisos de fabricantes**: Microsoft, Google Chrome, Cisco, Fortinet, Palo Alto, Red Hat, Ubuntu, Debian y CISA
- **Lista negra de URL** de phishing y malware (OpenPhish, URLhaus, ThreatFox)
- **Validador de URL** y **sandbox** (urlscan.io y VirusTotal)
- **Revisión de sitios e IP públicas**: puertos abiertos, fallas conocidas y seguridad web, sin instalar nada
- **Avisos**: cuando CISA confirma un ataque nuevo, se abre una *issue* y GitHub te escribe al correo

## Ponerlo en marcha

1. **Activa la página.** Settings → Pages → Source: **GitHub Actions**. En el plan gratuito, el repositorio debe ser público.
2. **Haz la primera carga.** Actions → **Actualizar datos** → Run workflow. Al terminar, el enlace del portal aparece en Settings → Pages.
3. **Malware (opcional).** Crea una clave gratis en <https://auth.abuse.ch/> y guárdala en Settings → Secrets and variables → Actions como `ABUSECH_AUTH_KEY`.
4. **Sandbox (opcional).** Guarda igual `VT_API_KEY` (<https://www.virustotal.com>), `URLSCAN_API_KEY` (<https://urlscan.io>) o las dos. Con una basta.

Las claves van solo en **Secrets**. Nunca las escribas en un archivo.

## Analizar una URL en el sandbox

En el portal, sección **Sandbox**. La primera vez pide un permiso de GitHub limitado a este repositorio (*Actions: read and write*), que se guarda solo en tu navegador. Las claves de urlscan y VirusTotal se quedan en Secrets. También puedes lanzarlo desde Actions → **Analizar URL en sandbox**.

> En un repositorio público, la URL y su resultado quedan a la vista de todos, y VirusTotal comparte lo que recibe. No envíes enlaces de clientes, privados o con contraseñas.

## Escaneo web, de equipo y de red

Cada uno tiene su sección en el portal. El de red acepta hasta 32 IP públicas. Los resultados no se guardan en este repositorio. Tu navegador consulta directamente a:

- **Google DNS**, para encontrar la IP y revisar SPF y DMARC
- **Shodan InternetDB**, puertos y posibles fallas ya observados (se renueva cada semana; no es un escaneo en vivo)
- **MDN HTTP Observatory**, que visita el sitio y califica su seguridad; el historial de cada dominio es público

Úsalo solo con sistemas tuyos o con autorización. No alcanza redes internas. 

## Analizar, reunir hallazgos e informar

Todo se procesa en tu navegador. Los hallazgos y los informes se guardan ahí y **no llegan a este repositorio**. Descarga una copia con frecuencia: si borras los datos del navegador, se pierden.

| Sección | Qué hace | Límite |
|---|---|---|
| Código estático | Busca claves, inyecciones y librerías vulnerables (OSV) en una carpeta o repositorio público | Son coincidencias de patrones; hay que confirmarlas |
| APIs | Revisa el diseño a partir del archivo OpenAPI | No envía peticiones a la API |
| Código dinámico | Genera un flujo con Semgrep y ZAP para el repositorio de tu aplicación | GitHub solo permite probar el software de ese mismo repositorio |
| Red local | Script de PowerShell legible, sin instalar nada; luego cargas el resultado | Una página web no puede entrar sola en una red interna |
| Importar | Nmap, Nessus, OpenVAS, Burp, ZAP, Nuclei y SARIF | Exporta antes el archivo desde cada herramienta |
| Cuentas falsas | Escribes lo que ves en un perfil de Facebook, Instagram, TikTok u otra red y ves su nivel de sospecha con las razones | No lee perfiles ni da un veredicto: es una orientación |
| Informe | Documento editable en Word, HTML o PDF | Revísalo antes de entregarlo |

Para las librerías, el navegador envía a [OSV](https://osv.dev) su nombre y versión.

## Escáner con Nmap (opcional)

En el portal, sección **Mi red local**, descarga el escáner para Windows y ábrelo. Usa [Nmap](https://nmap.org) y se conecta con el portal en tu propio navegador.

- Solo escucha en `localhost`, solo acepta órdenes de este portal con un código secreto, y solo escanea los objetivos que autorices en su ventana.
- Los resultados se quedan en tu equipo.
- Nmap consulta a vulners.com con el nombre y la versión de los programas encontrados.

## Límites

- "Posible día cero" es una estimación: la falla entró en el catálogo de ataques a más tardar un día después de publicarse.
- Que una URL no esté en la lista no demuestra que sea segura.
- Las fuentes tienen condiciones propias; revísalas antes de un uso comercial.
- `portal/data/lista_negra.txt` contiene enlaces activos y peligrosos. Es para herramientas de bloqueo, no para abrirlos.

## Probar en tu equipo

```
python3 tests/test_portal.py
node --test tests/motor.test.js tests/redes.test.js
python3 scripts/actualizar.py
python3 -m http.server -d portal 8000
```
