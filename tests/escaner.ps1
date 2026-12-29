# Prueba el escaner en Windows PowerShell contra un servidor de prueba del propio equipo.
$ErrorActionPreference = 'Stop'
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + $env:Path
$py = "import http.server as h`nclass S(h.BaseHTTPRequestHandler):`n    server_version='Apache/2.4.49 (Unix)'; sys_version=''`n    def do_GET(s):`n        s.send_response(200); s.send_header('Set-Cookie','PHPSESSID=1'); s.send_header('Content-Type','text/html'); s.end_headers(); s.wfile.write(b'<title>prueba</title>')`n    do_HEAD=do_GET`nh.ThreadingHTTPServer(('127.0.0.1',8080),S).serve_forever()"
$tmp = Join-Path $env:RUNNER_TEMP 'con espacio'; New-Item -ItemType Directory -Force $tmp | Out-Null
Set-Content (Join-Path $env:RUNNER_TEMP 'srv.py') $py -Encoding ASCII
Start-Process python -ArgumentList (Join-Path $env:RUNNER_TEMP 'srv.py') -WindowStyle Hidden
$esc = Join-Path $PWD 'escaner\escaner.ps1'
Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$esc`" -SinPreguntas -Objetivo 127.0.0.0/24 -Carpeta `"$tmp`"" -RedirectStandardOutput "$env:RUNNER_TEMP\out.txt" -RedirectStandardError "$env:RUNNER_TEMP\err.txt" -WindowStyle Hidden
Start-Sleep 6
$cod = (Get-Content (Join-Path $tmp 'codigo.txt')).Trim()
function Pide($m, $r, $cuerpo, $origen = 'https://andmar08.github.io', $c = $cod) {
  $a = @('-s', '-m', '20', '-w', '|%{http_code}', '-X', $m, '-H', "Origin: $origen", '-H', "X-Codigo: $c")
  if ($m -eq 'POST') { $f = Join-Path $env:RUNNER_TEMP 'c.json'; [IO.File]::WriteAllText($f, [string]$cuerpo); $a += @('--data-binary', "@$f") }
  return (& curl.exe @a "http://localhost:8765$r") -join "`n"
}
function Afirma($ok, $que, $v) { if ($ok) { Write-Host "OK  $que" } else { Write-Host "MAL $que => $v"; Get-Content "$env:RUNNER_TEMP\out.txt", "$env:RUNNER_TEMP\err.txt"; exit 1 } }
$v = Pide GET /estado; Afirma ($v -match '127\.0\.0\.0/24' -and $v -match '\|200$') 'estado' $v
$v = Pide GET /estado '' 'https://malo.example'; Afirma ($v -match '\|403$') 'otro origen' $v
$v = Pide GET /estado '' 'https://andmar08.github.io' 'x'; Afirma ($v -match '\|401$') 'codigo malo' $v
$v = Pide OPTIONS /escanear; Afirma ($v -match '\|200$') 'preflight' $v
foreach ($t in '8.8.8.8', '127.0.0.0/16', '-iL x', '127.0.0.1 8.8.8.8', '127.0.0.1-255', 'otro.local') { $v = Pide POST /escanear (@{ tipo = 'equipo'; objetivo = $t } | ConvertTo-Json -Compress); Afirma ($v -match '\|(400|403)$') "rechaza $t" $v }
$v = Pide POST /escanear '{"tipo":"web","objetivo":"127.0.0.1","puerto":"80 -iL x"}'; Afirma ($v -match '\|400$') 'puerto malo' $v
$v = Pide POST /escanear '{"tipo":"web","objetivo":"127.0.0.1","puerto":8080}'; Afirma ($v -match '\|202$') 'inicia' $v
$v = Pide POST /escanear '{"tipo":"equipo","objetivo":"127.0.0.1"}'; Afirma ($v -match '\|409$') 'uno a la vez' $v
for ($i = 0; $i -lt 60; $i++) { Start-Sleep 3; $v = Pide GET /estado; if ($v -match '"trabajo":null') { break } }
Afirma ($v -match '"hayResultado":true') 'termina' $v
$v = Pide GET /resultado; $v | Out-File "$env:RUNNER_TEMP\r.xml"
Write-Host $v
Afirma ($v -match 'portid="8080"' -and $v -match '2\.4\.49') 'detecta el programa' ''
Afirma ($v -match 'CVE-2021-41773') 'encuentra fallas' ''
$v = Pide POST /escanear '{"tipo":"equipo","objetivo":"127.0.0.1"}'; $v = Pide POST /cancelar ''; Afirma ($v -match '\|200$') 'cancela' $v
$v = Pide GET /estado; Afirma ($v -match '"trabajo":null') 'queda libre' $v
