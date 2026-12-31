# Puente del Portal de Ciberseguridad
# Pega todo esto en PowerShell (Windows) y pulsa Enter. NO instala nada ni pide administrador.
# Deja la ventana abierta mientras trabajas; al cerrarla, el puente se acaba y no deja nada.
# Usa esto solo en equipos o redes tuyos o con autorizacion por escrito del dueno.
$ErrorActionPreference = 'Stop'
$CODIGO = '__CODIGO__'
$ORIGEN = '__ORIGEN__'
$PUERTO = 8765

function Inventario {
  $so = Get-CimInstance Win32_OperatingSystem
  $svc = @()
  try {
    foreach ($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
      $p = $null; try { $p = Get-Process -Id $c.OwningProcess -ErrorAction Stop } catch {}
      $svc += [pscustomobject]@{ puerto = [int]$c.LocalPort; direccion = "$($c.LocalAddress)"; proceso = $(if ($p) { $p.ProcessName } else { '' }); ruta = $(if ($p) { "$($p.Path)" } else { '' }) }
    }
    $svc = $svc | Sort-Object puerto -Unique
  } catch {}
  $prog = @()
  foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    try { Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { $prog += [pscustomobject]@{ nombre = "$($_.DisplayName)"; version = "$($_.DisplayVersion)" } } } catch {}
  }
  $prog = $prog | Sort-Object nombre -Unique
  $hot = @(); try { $hot = Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 15 | ForEach-Object { "$($_.HotFixID) $(if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') })" } } catch {}
  [pscustomobject]@{
    equipo          = $env:COMPUTERNAME
    so              = $so.Caption
    version         = $so.Version
    usuario         = $env:USERNAME
    servicios       = $svc
    programas       = $prog
    actualizaciones = $hot
    nota            = 'Leido con los permisos normales del usuario. Sin Nmap no se detecta huella de otro sistema ni puertos UDP.'
  }
}

function EsPrivada($ip) {
  $ip = "$ip" -replace '/.*', ''
  if ($ip -eq 'localhost' -or $ip -match '^127\.') { return $true }
  if ($ip -match '^10\.') { return $true }
  if ($ip -match '^192\.168\.') { return $true }
  if ($ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') { return $true }
  if ($ip -match '^169\.254\.') { return $true }
  return $false
}

function ConectaPuerto($ip, $pt, $ms) {
  try { $t = [Net.Sockets.TcpClient]::new(); $a = $t.BeginConnect($ip, $pt, $null, $null); $ok = $a.AsyncWaitHandle.WaitOne($ms); if ($ok) { $t.EndConnect($a) }; $t.Close(); return $ok } catch { return $false }
}

function EscaneaRed($obj, $nivel) {
  if (-not (EsPrivada $obj)) { return [pscustomobject]@{ error = 'Solo se permiten direcciones privadas. Lo publico se analiza desde el portal, en la nube.' } }
  $base = "$obj" -replace '/.*', ''
  $rango = @()
  if ("$obj" -match '/24$') { $pre = ($base -replace '\.\d+$', ''); 1..254 | ForEach-Object { $rango += "$pre.$_" } } else { $rango += $base }
  $puertos = switch ($nivel) { 'minimo' { @() } 'suave' { @(22, 80, 135, 139, 443, 445, 3389) } default { @(21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 8080, 8443) } }
  $equipos = @()
  foreach ($ip in $rango) {
    $vivo = $false
    try { $vivo = Test-Connection -ComputerName $ip -Count 1 -Quiet -ErrorAction SilentlyContinue } catch {}
    if (-not $vivo) { foreach ($pt in @(445, 80, 443, 139)) { if (ConectaPuerto $ip $pt 250) { $vivo = $true; break } } }
    if (-not $vivo) { continue }
    $nombre = ''; try { $nombre = [Net.Dns]::GetHostEntry($ip).HostName } catch {}
    $abiertos = @(); foreach ($pt in $puertos) { if (ConectaPuerto $ip $pt 400) { $abiertos += [int]$pt } }
    $equipos += [pscustomobject]@{ ip = "$ip"; nombre = "$nombre"; puertos = $abiertos }
  }
  [pscustomobject]@{ objetivo = "$obj"; nivel = "$nivel"; equipos = $equipos; nota = 'Descubrimiento y puertos con PowerShell. Sin Nmap no hay version del servicio ni deteccion de fallas por version; para eso, sube un informe de Nmap/Greenbone al portal.' }
}

function Responde($st, $codigo, $contentType, $cuerpoBytes) {
  $cors = "Access-Control-Allow-Origin: $ORIGEN`r`nAccess-Control-Allow-Private-Network: true`r`nAccess-Control-Allow-Methods: GET, OPTIONS`r`nAccess-Control-Allow-Headers: X-Codigo, Content-Type`r`nVary: Origin"
  $largo = $(if ($cuerpoBytes) { $cuerpoBytes.Length } else { 0 })
  $head = "HTTP/1.1 $codigo`r`n$cors`r`nContent-Type: $contentType`r`nContent-Length: $largo`r`nConnection: close`r`n`r`n"
  $hb = [Text.Encoding]::ASCII.GetBytes($head)
  $st.Write($hb, 0, $hb.Length)
  if ($cuerpoBytes -and $cuerpoBytes.Length) { $st.Write($cuerpoBytes, 0, $cuerpoBytes.Length) }
  $st.Flush()
}

$list = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $PUERTO)
try { $list.Start() } catch {
  Write-Host ""
  Write-Host "  No pude abrir el puerto $PUERTO. Quiza ya hay otro puente abierto." -ForegroundColor Red
  Write-Host "  Cierra la otra ventana de PowerShell e intenta de nuevo." -ForegroundColor Yellow
  return
}
Write-Host ""
Write-Host "  Puente conectado. Vuelve al portal: ya puede analizar este equipo y tu red." -ForegroundColor Green
Write-Host "  Deja esta ventana abierta mientras trabajas." -ForegroundColor Yellow
Write-Host "  Para terminar, cierra la ventana o pulsa Ctrl+C. No queda nada corriendo." -ForegroundColor Yellow
Write-Host ""

while ($true) {
  $cli = $list.AcceptTcpClient()
  try {
    $st = $cli.GetStream(); $st.ReadTimeout = 8000
    $buf = New-Object byte[] 16384; $ms = New-Object IO.MemoryStream
    do { $n = $st.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $ms.Write($buf, 0, $n) } while ($st.DataAvailable)
    $txt = [Text.Encoding]::ASCII.GetString($ms.ToArray())
    $linea = ($txt -split "`r`n")[0]
    $metodo = ($linea -split ' ')[0]
    $ruta = ($linea -split ' ')[1]
    if ($metodo -eq 'OPTIONS') { Responde $st '204 No Content' 'text/plain' $null }
    elseif (-not ($txt -match "(?im)^X-Codigo:\s*$([regex]::Escape($CODIGO))\s*$")) {
      Responde $st '403 Forbidden' 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes('{"error":"codigo"}'))
    } else {
      $datos = $null
      if ($ruta -match '^/equipo') { $datos = Inventario }
      elseif ($ruta -match '^/red') {
        $q = @{}; (($ruta -split '\?', 2)[1] -split '&') | ForEach-Object { $kv = $_ -split '=', 2; if ($kv[0]) { $q[$kv[0]] = [Uri]::UnescapeDataString("$($kv[1])") } }
        $datos = EscaneaRed $q['obj'] $(if ($q['nivel']) { $q['nivel'] } else { 'suave' })
      } else { $datos = [pscustomobject]@{ ok = $true; equipo = $env:COMPUTERNAME; so = (Get-CimInstance Win32_OperatingSystem).Caption } }
      $json = $datos | ConvertTo-Json -Depth 6 -Compress
      Responde $st '200 OK' 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($json))
    }
  } catch {} finally { try { $cli.Close() } catch {} }
}
