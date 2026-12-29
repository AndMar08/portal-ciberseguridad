# Prueba el script de descubrimiento en Windows PowerShell contra un servidor del propio equipo.
$ErrorActionPreference = 'Stop'
$py = "import http.server as h`nclass S(h.BaseHTTPRequestHandler):`n    server_version='Apache/2.4.49'; sys_version=''`n    def do_GET(s):`n        s.send_response(200); s.send_header('X-Frame-Options','DENY'); s.end_headers(); s.wfile.write(b'hola')`nh.ThreadingHTTPServer(('127.0.0.1',8080),S).serve_forever()"
Set-Content "$env:RUNNER_TEMP\s.py" $py -Encoding ASCII; Start-Process python -ArgumentList "$env:RUNNER_TEMP\s.py" -WindowStyle Hidden; Start-Sleep 3
$f = "$env:RUNNER_TEMP\red.json"
$s = (Get-Content portal\scripts\red-local.ps1 -Raw) -replace "'192\.168\.1\.0/24'", "'127.0.0.1'" -replace '(?m)^\$Salida .*$', "`$Salida = '$f'"
Invoke-Expression $s
$j = Get-Content $f -Raw; Write-Host $j; $d = $j | ConvertFrom-Json
$w = $d.equipos[0].servicios | Where-Object { $_.puerto -eq 8080 }
if ($d.tipo -ne 'portal-red' -or $d.equipos[0].ip -ne '127.0.0.1' -or $w.cabeceras.server -notmatch '2\.4\.49' -or $w.estado -ne 200) { throw 'No detecto el servidor' }
$t = Measure-Command { Invoke-Expression ($s -replace "'127\.0\.0\.1'", "'127.0.0.0/28'") }; Write-Host "28: $($t.TotalSeconds) s"
Write-Host 'OK red local'
