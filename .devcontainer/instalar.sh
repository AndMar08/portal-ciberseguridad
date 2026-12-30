#!/usr/bin/env bash
# Instala herramientas estándar de reconocimiento y validación para pruebas AUTORIZADAS.
# Úsalas solo sobre sistemas tuyos o con permiso por escrito. No para escaneo masivo ni contra terceros.
set -u
echo "Instalando herramientas (puede tardar unos minutos)…"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  nmap dnsutils whatweb nikto sslscan hydra wafw00f dirb seclists curl jq openssl 2>/dev/null || true
# Nuclei y ffuf desde Go (binarios oficiales)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null || true
go install -v github.com/ffuf/ffuf/v2@latest 2>/dev/null || true
# Atajo: escribe "herramientas" para ver la lista
cat > /tmp/herramientas.sh <<'EOT'
echo "Herramientas del laboratorio (solo objetivos autorizados):"
for t in nmap dig whatweb nikto sslscan hydra wafw00f dirb nuclei ffuf curl jq openssl; do
  if command -v "$t" >/dev/null 2>&1; then printf "  ✔ %-10s %s\n" "$t" "$(command -v $t)"; else printf "  x %-10s (no disponible)\n" "$t"; fi
done
echo "Ejemplo: nmap -sV -oX resultado.xml ejemplo-autorizado.com   (luego importa el XML en el portal)"
EOT
sudo mv /tmp/herramientas.sh /usr/local/bin/herramientas && sudo chmod +x /usr/local/bin/herramientas
echo "Listo. Escribe 'herramientas' para ver la lista."
