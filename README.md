# Portal de ciberseguridad

Panel que se actualiza solo cada 6 horas con:

- **Fallas que se están explotando** (CISA KEV), con etiqueta de posible día cero y de ransomware
- **CVE críticos nuevos** (NVD) y su probabilidad de ataque (EPSS)
- **Lista negra de URL** de phishing y malware (OpenPhish, URLhaus, ThreatFox)
- **Validador de URL** y **sandbox** (urlscan.io y VirusTotal)
- **Avisos**: cuando CISA confirma un ataque nuevo, se abre una *issue* y GitHub te escribe al correo

## Ponerlo en marcha

1. **Activa la página.** Settings → Pages → Source: **GitHub Actions**. En el plan gratuito, el repositorio debe ser público.
2. **Haz la primera carga.** Actions → **Actualizar datos** → Run workflow. Al terminar, el enlace del portal aparece en Settings → Pages.
3. **Malware (opcional).** Crea una clave gratis en <https://auth.abuse.ch/> y guárdala en Settings → Secrets and variables → Actions como `ABUSECH_AUTH_KEY`.
4. **Sandbox (opcional).** Guarda igual `URLSCAN_API_KEY` (<https://urlscan.io>) y/o `VT_API_KEY` (<https://www.virustotal.com>).

Las claves van solo en **Secrets**. Nunca las escribas en un archivo.

## Analizar una URL en el sandbox

Actions → **Analizar URL en sandbox** → Run workflow → pega la URL. El veredicto aparece en el portal.

> En un repositorio público, la URL y su resultado quedan a la vista de todos, y VirusTotal comparte lo que recibe. No envíes enlaces de clientes, privados o con contraseñas.

## Límites

- "Posible día cero" es una estimación: la falla entró en el catálogo de ataques como mucho 14 días después de publicarse.
- Que una URL no esté en la lista no demuestra que sea segura.
- Las fuentes tienen condiciones propias; revísalas antes de un uso comercial.
- `portal/data/lista_negra.txt` contiene enlaces activos y peligrosos. Es para herramientas de bloqueo, no para abrirlos.

## Probar en tu equipo

```
python3 tests/test_portal.py
python3 scripts/actualizar.py
python3 -m http.server -d portal 8000
```
