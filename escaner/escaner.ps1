# Escáner local del Portal de ciberseguridad.
# Escucha solo en este equipo (localhost), acepta órdenes solo de tu portal y escanea solo los objetivos que tú autorices aquí.
param(
  [int]$Puerto = 8765,
  [string]$Origen = 'https://andmar08.github.io',
  [string]$Portal = 'https://andmar08.github.io/portal-ciberseguridad/',
  [string]$Carpeta = (Join-Path $env:LOCALAPPDATA 'PortalEscaner'),
  [string]$Objetivo = '',      # autoriza un objetivo sin preguntar (pruebas)
  [switch]$SinPreguntas
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Carpeta | Out-Null
$fObjetivos = Join-Path $Carpeta 'objetivos.txt'
$fCodigo = Join-Path $Carpeta 'codigo.txt'
$fXml = Join-Path $Carpeta 'ultimo.xml'
$fTmp = Join-Path $Carpeta 'en-curso.xml'
$reIp = '^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(/(2[4-9]|3[0-2]))?$'
$reNombre = '^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'

function Test-Formato([string]$t) { return ($t -match $reIp) -or ($t -match $reNombre) }

function Get-Rango([string]$t) {
  $p = $t.Split('/'); $n = [double]0
  foreach ($o in $p[0].Split('.')) { $n = $n * 256 + [int]$o }
  $bits = 32; if ($p.Count -gt 1) { $bits = [int]$p[1] }
  $tam = [math]::Pow(2, 32 - $bits); $ini = [math]::Floor($n / $tam) * $tam
  return @($ini, ($ini + $tam - 1))
}

function Test-Autorizado([string]$t, [string[]]$lista) {
  foreach ($a in $lista) {
    if ($a -eq $t) { return $true }
    if (($a -match $reIp) -and ($t -match $reIp)) {
      $ra = Get-Rango $a; $rt = Get-Rango $t
      if ($rt[0] -ge $ra[0] -and $rt[1] -le $ra[1]) { return $true }
    }
  }
  return $false
}

function Get-Objetivos {
  if (-not (Test-Path $fObjetivos)) { return @() }
  return @(Get-Content $fObjetivos | ForEach-Object { $_.Trim() } | Where-Object { $_ -and (Test-Formato $_) })
}

function Find-Nmap {
  $c = Get-Command nmap.exe -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  foreach ($b in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
    if ($b) { $r = Join-Path $b 'Nmap\nmap.exe'; if (Test-Path $r) { return $r } }
  }
  return $null
}

function Get-MiRed {
  try {
    $c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address } | Select-Object -First 1
    $ip = @($c.IPv4Address)[0].IPAddress
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') { return ($ip -replace '\.\d+$', '.0/24') }
  } catch { }
  return ''
}

Write-Host ''
Write-Host '  Portal de ciberseguridad: escaner local' -ForegroundColor Red
Write-Host ''

# 1. Nmap
$nmap = Find-Nmap
if (-not $nmap -and -not $SinPreguntas) {
  Write-Host 'Falta Nmap, el programa gratuito que hace el escaneo.'
  if ((Read-Host 'Escribe S para instalarlo ahora') -match '^[sS]') {
    if (Get-Command winget -ErrorAction SilentlyContinue) { winget install -e --id Insecure.Nmap }
    $nmap = Find-Nmap
    if (-not $nmap) {
      Write-Host 'No se pudo instalar solo. Se abrira la pagina oficial: descarga "Latest stable release self-installer".'
      Start-Process 'https://nmap.org/download.html#windows'
      Read-Host 'Cuando termines de instalarlo, pulsa Enter' | Out-Null
      $nmap = Find-Nmap
    }
  }
}
if (-not $nmap) { Write-Host 'Sin Nmap no se puede escanear. Instalalo y vuelve a abrir este programa.' -ForegroundColor Yellow; exit 1 }

# 2. Objetivos autorizados: solo se cambian aqui, nunca desde la pagina web
if ($Objetivo) {
  if (-not (Test-Formato $Objetivo)) { Write-Host 'Objetivo no valido'; exit 1 }
  Set-Content -Path $fObjetivos -Value $Objetivo -Encoding ASCII
}
if (-not $SinPreguntas) {
  $lista = @(Get-Objetivos)
  if ($lista.Count -eq 0) {
    $red = Get-MiRed
    if ($red) {
      Write-Host "Tu red parece ser $red."
      if ((Read-Host 'Es tuya o tienes permiso para escanearla? Escribe S para autorizarla') -match '^[sS]') { Add-Content -Path $fObjetivos -Value $red -Encoding ASCII }
    }
  }
  while ($true) {
    $lista = @(Get-Objetivos)
    Write-Host ''
    Write-Host ('Objetivos autorizados: ' + $(if ($lista.Count) { $lista -join ', ' } else { 'ninguno' }))
    $n = (Read-Host 'Escribe otra IP, red (/24 o menor) o nombre que sea tuyo o tengas permiso para escanear. Enter para seguir').Trim()
    if (-not $n) { if ($lista.Count) { break } else { continue } }
    if (Test-Formato $n) { Add-Content -Path $fObjetivos -Value $n -Encoding ASCII } else { Write-Host 'No lo entendi. Ejemplos: 192.168.1.20, 192.168.1.0/24, servidor.local' -ForegroundColor Yellow }
  }
}

# 3. Codigo secreto que enlaza este equipo con tu navegador
if (Test-Path $fCodigo) { $codigo = (Get-Content $fCodigo -TotalCount 1).Trim() } else { $codigo = '' }
if ($codigo -notmatch '^[a-f0-9]{32}$') {
  $b = New-Object byte[] 16; $g = [Security.Cryptography.RandomNumberGenerator]::Create(); $g.GetBytes($b); $g.Dispose()
  $codigo = -join ($b | ForEach-Object { $_.ToString('x2') })
  Set-Content -Path $fCodigo -Value $codigo -Encoding ASCII
}

# Sin Npcap, Nmap solo puede usar conexiones normales
$modo = ''
if (-not (Get-Service npcap -ErrorAction SilentlyContinue)) { $modo = '-sT --unprivileged ' }
# Tipos validos y niveles de intensidad. Nmap es el unico motor.
$tiposOk = @('completo', 'ipscan', 'nmap', 'fingerprint', 'vuln', 'web')
$nivelesOk = @('pasivo', 'suave', 'completo')

function Build-Args([string]$tipo, [string]$inten, [int]$puerto) {
  if ($inten -notin $nivelesOk) { $inten = 'suave' }
  # Intensidad: ritmo y numero de puertos (menos invasivo = mas lento, menos puertos)
  $vel = switch ($inten) { 'completo' { '-T4' } 'pasivo' { '' } default { '-T2 --max-retries 1 --scan-delay 40ms' } }
  $ports = if ($inten -eq 'completo') { '--top-ports 1000' } else { '--top-ports 100' }
  # Scripts de vulnerabilidades: en suave solo los informativos (SMB/NetBIOS), en completo tambien vulners
  $scrV = if ($inten -eq 'completo') { '--script "vulners,nbstat,smb-os-discovery,smb-security-mode" --script-timeout 60s' } else { '--script "nbstat,smb-os-discovery" --script-timeout 40s' }
  $os = if ($inten -eq 'completo') { '-O --osscan-guess' } else { '' }
  switch ($tipo) {
    'ipscan'      { return "-sn -R --host-timeout 3m" }
    'nmap'        { return "-sV -Pn --open --version-light $vel $ports --host-timeout 15m" }
    'fingerprint' { return "-sV -O --osscan-guess -Pn --open $vel $ports --host-timeout 15m" }
    'vuln'        { return "-sV -Pn --open $vel $ports $scrV --host-timeout 15m" }
    'web'         { return "-sV -Pn $vel -p $puerto --script `"vulners,http-title,http-enum,http-git,http-methods,http-cookie-flags,http-config-backup,ssl-cert,ssl-enum-ciphers`" --script-timeout 3m --host-timeout 15m" }
    'completo'    {
      if ($inten -eq 'pasivo') { return "-sn -R --host-timeout 5m" }   # pasivo: solo descubrir, sin tocar puertos
      return "-sV -Pn --open $vel $ports $os $scrV --host-timeout 20m"   # un solo Nmap: equipos+puertos+huella+fallas
    }
    default { return $null }
  }
}
$script:proceso = $null
$script:trabajo = $null
$script:fallo = ''

function Update-Trabajo {
  if ($script:proceso -and $script:proceso.HasExited) {
    $ok = $script:proceso.ExitCode -eq 0 -and (Test-Path $fTmp) -and ((Get-Content $fTmp -Tail 3) -join '') -match '</nmaprun>'
    if ($ok) { Move-Item -Force $fTmp $fXml; $script:fallo = ''; Write-Host '  Escaneo terminado.' } else { $script:fallo = 'El escaneo no termino bien'; Write-Host '  El escaneo no termino bien.' -ForegroundColor Yellow }
    $script:proceso.Dispose(); $script:proceso = $null; $script:trabajo = $null
  }
}

function Start-Escaneo([string]$tipo, [string]$inten, [string]$obj, [int]$puerto) {
  if (Test-Path $fTmp) { Remove-Item -Force $fTmp }
  $argn = Build-Args $tipo $inten $puerto
  $i = New-Object Diagnostics.ProcessStartInfo
  $i.FileName = $nmap; $i.UseShellExecute = $false; $i.CreateNoWindow = $true
  $i.Arguments = $modo + $argn + ' -oX "' + $fTmp + '" ' + $obj
  $script:proceso = [Diagnostics.Process]::Start($i)
  $script:trabajo = @{ tipo = $tipo; intensidad = $inten; objetivo = $obj; inicio = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
  Write-Host "  Escaneando $obj ($tipo, $inten)..."
}

function Send-Respuesta($ctx, [int]$estado, [string]$texto, [string]$tipo) {
  $b = [Text.Encoding]::UTF8.GetBytes($texto); $r = $ctx.Response
  $r.StatusCode = $estado; $r.ContentType = $tipo + '; charset=utf-8'; $r.ContentLength64 = $b.Length
  $r.Headers['Cache-Control'] = 'no-store'; $r.Headers['X-Content-Type-Options'] = 'nosniff'
  if ($b.Length) { $r.OutputStream.Write($b, 0, $b.Length) }
  $r.Close()
}
function Send-Json($ctx, [int]$estado, $dato) { Send-Respuesta $ctx $estado (ConvertTo-Json $dato -Depth 5 -Compress) 'application/json' }

function Invoke-Peticion($ctx) {
  $q = $ctx.Request; $r = $ctx.Response
  if ($q.Headers['Origin'] -cne $Origen) { return Send-Json $ctx 403 @{ error = 'Origen no permitido' } }
  $r.Headers['Access-Control-Allow-Origin'] = $Origen; $r.Headers['Vary'] = 'Origin'
  if ($q.HttpMethod -eq 'OPTIONS') {
    $r.Headers['Access-Control-Allow-Methods'] = 'GET, POST'; $r.Headers['Access-Control-Allow-Headers'] = 'X-Codigo, Content-Type'
    $r.Headers['Access-Control-Allow-Private-Network'] = 'true'; $r.Headers['Access-Control-Max-Age'] = '600'
    return Send-Respuesta $ctx 200 '' 'text/plain'
  }
  if ($q.Headers['X-Codigo'] -cne $codigo) { return Send-Json $ctx 401 @{ error = 'Codigo incorrecto' } }
  Update-Trabajo
  $ruta = $q.HttpMethod + ' ' + $q.Url.AbsolutePath
  if ($ruta -eq 'GET /estado') {
    return Send-Json $ctx 200 @{ version = 1; objetivos = @(Get-Objetivos); trabajo = $script:trabajo; error = $script:fallo; hayResultado = (Test-Path $fXml) }
  }
  if ($ruta -eq 'GET /resultado') {
    if (-not (Test-Path $fXml)) { return Send-Json $ctx 404 @{ error = 'Sin resultados' } }
    return Send-Respuesta $ctx 200 ([IO.File]::ReadAllText($fXml)) 'application/xml'
  }
  if ($ruta -eq 'POST /cancelar') {
    if ($script:proceso) { try { $script:proceso.Kill() } catch { }; $script:proceso.Dispose(); $script:proceso = $null; $script:trabajo = $null; Write-Host '  Escaneo cancelado.' }
    return Send-Json $ctx 200 @{ ok = $true }
  }
  if ($ruta -eq 'POST /escanear') {
    if ($q.ContentLength64 -lt 2 -or $q.ContentLength64 -gt 2000) { return Send-Json $ctx 400 @{ error = 'Peticion no valida' } }
    if ($script:proceso) { return Send-Json $ctx 409 @{ error = 'Ya hay un escaneo en curso' } }
    $l = New-Object IO.StreamReader($q.InputStream, [Text.Encoding]::UTF8)
    try { $d = $l.ReadToEnd() | ConvertFrom-Json } catch { return Send-Json $ctx 400 @{ error = 'Peticion no valida' } } finally { $l.Dispose() }
    $tipo = [string]$d.tipo; $inten = [string]$d.intensidad; $obj = [string]$d.objetivo; $pto = 0
    if ($inten -notin $nivelesOk) { $inten = 'suave' }
    if ($tipo -notin $tiposOk -or -not (Test-Formato $obj)) { return Send-Json $ctx 400 @{ error = 'Objetivo no valido' } }
    if ($tipo -eq 'web' -and (-not [int]::TryParse([string]$d.puerto, [ref]$pto) -or $pto -lt 1 -or $pto -gt 65535)) { return Send-Json $ctx 400 @{ error = 'Puerto no valido' } }
    if (-not (Test-Autorizado $obj @(Get-Objetivos))) { return Send-Json $ctx 403 @{ error = 'Ese objetivo no esta autorizado en el escaner' } }
    Start-Escaneo $tipo $inten $obj $pto
    return Send-Json $ctx 202 @{ ok = $true }
  }
  return Send-Json $ctx 404 @{ error = 'No existe' }
}

$oidor = New-Object Net.HttpListener
$oidor.Prefixes.Add("http://localhost:$Puerto/")
try { $oidor.Start() } catch { Write-Host 'No se pudo iniciar. Quiza el escaner ya esta abierto en otra ventana.' -ForegroundColor Yellow; exit 1 }
Write-Host ''
Write-Host 'Listo. Deja esta ventana abierta mientras escaneas. Para terminar, cierrala.' -ForegroundColor Green
if (-not $SinPreguntas) { Start-Process ($Portal + '#local=' + $codigo) }
try {
  while ($true) {
    $espera = $oidor.BeginGetContext($null, $null)
    while (-not $espera.AsyncWaitHandle.WaitOne(500)) { Update-Trabajo }
    try { $ctx = $oidor.EndGetContext($espera); Invoke-Peticion $ctx | Out-Null }
    catch { Write-Host ('  Error: ' + $_.Exception.Message) -ForegroundColor Yellow; try { $ctx.Response.Abort() } catch { } }
  }
} finally {
  if ($script:proceso) { try { $script:proceso.Kill() } catch { } }
  $oidor.Close()
}
