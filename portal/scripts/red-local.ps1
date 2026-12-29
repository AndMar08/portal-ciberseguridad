# Descubrimiento de red local con lo que ya trae Windows. No instala nada ni envia datos a internet.
# Uselo solo en redes propias o con autorizacion por escrito.
$Red     = '192.168.1.0/24'   # IP o red de /24 a /32
$Salida  = Join-Path ([Environment]::GetFolderPath('Desktop')) 'portal-red.json'
$Puertos = 21,22,23,25,53,80,110,135,139,143,389,443,445,993,1433,1521,2375,3000,3306,3389,5000,5432,5900,5985,6379,8000,8080,8443,8888,9200,11211,27017

& {
  if ($Red -notmatch '^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(/(2[4-9]|3[0-2]))?$') { Write-Host 'La red debe ser una IP o un rango de /24 a /32.'; return }
  $p = $Red.Split('/'); $bits = 32; if ($p.Count -gt 1) { $bits = [int]$p[1] }
  $o = $p[0].Split('.'); $tam = [int][math]::Pow(2, 32 - $bits); $ini = [int]([math]::Floor([int]$o[3] / $tam) * $tam)
  $ips = $ini..($ini + $tam - 1) | ForEach-Object { '{0}.{1}.{2}.{3}' -f $o[0], $o[1], $o[2], $_ }
  if ($bits -lt 31) { $ips = $ips[1..($ips.Count - 2)] }

  $revisar = {
    param($ip, $puertos)
    $abiertos = @()
    # Abre conexiones normales en paralelo y espera hasta 1,2 segundos
    $pend = foreach ($n in $puertos) { $c = New-Object Net.Sockets.TcpClient; try { @{ n = $n; c = $c; t = $c.ConnectAsync($ip, $n) } } catch { $c.Close() } }
    Start-Sleep -Milliseconds 1200
    foreach ($x in $pend) { if ($x.t.Status -eq 'RanToCompletion' -and $x.c.Connected) { $abiertos += $x.n }; $x.c.Close() }
    if (-not $abiertos.Count) { return }
    $nombre = ''; try { $nombre = [Net.Dns]::GetHostEntry($ip).HostName } catch { }
    $servicios = foreach ($n in $abiertos) {
      $s = @{ puerto = $n; web = $false; estado = 0; cabeceras = @{}; tls = ''; vence = ''; banner = '' }
      if ($n -in 80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9200) {
        $c = New-Object Net.Sockets.TcpClient
        try {
          $c.ReceiveTimeout = 4000; $c.SendTimeout = 4000; $c.Connect($ip, $n); $f = $c.GetStream()
          if ($n -in 443, 8443) {
            # Acepta cualquier certificado solo para poder leer sus datos
            $f = New-Object Net.Security.SslStream($f, $false, ([Net.Security.RemoteCertificateValidationCallback] { $true }))
            $f.AuthenticateAsClient($ip); $s.tls = [string]$f.SslProtocol
            $s.vence = ([Security.Cryptography.X509Certificates.X509Certificate2]$f.RemoteCertificate).NotAfter.ToUniversalTime().ToString('yyyy-MM-dd')
          }
          $b = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $ip`r`nUser-Agent: portal-ciberseguridad`r`nConnection: close`r`n`r`n")
          $f.Write($b, 0, $b.Length); $l = New-Object IO.StreamReader($f)
          if ($l.ReadLine() -match '^HTTP/\S+ (\d+)') {
            $s.web = $true; $s.estado = [int]$Matches[1]
            for ($i = 0; $i -lt 60; $i++) { $t = $l.ReadLine(); if (-not $t) { break }; $k, $v = $t.Split(':', 2); if ($v -and $k -ne 'Set-Cookie') { $s.cabeceras[$k.ToLower()] = $v.Trim() } }
          }
        } catch { } finally { $c.Close() }
      } elseif ($n -in 21, 22, 25, 110, 143) {
        $c = New-Object Net.Sockets.TcpClient
        try { $c.ReceiveTimeout = 2000; $c.Connect($ip, $n); $b = New-Object byte[] 200; $k = $c.GetStream().Read($b, 0, 200); $s.banner = ([Text.Encoding]::ASCII.GetString($b, 0, $k) -replace '[^\x20-\x7E]', ' ').Trim() } catch { } finally { $c.Close() }
      }
      $s
    }
    @{ ip = $ip; nombre = $nombre; servicios = @($servicios) }
  }

  Write-Host "Revisando $($ips.Count) direcciones de $Red..."
  $grupo = [RunspaceFactory]::CreateRunspacePool(1, 24); $grupo.Open()
  $tareas = foreach ($ip in $ips) { $t = [PowerShell]::Create(); $t.RunspacePool = $grupo; [void]$t.AddScript($revisar).AddArgument($ip).AddArgument($Puertos); @{ t = $t; r = $t.BeginInvoke() } }
  $equipos = @(foreach ($x in $tareas) { try { $x.t.EndInvoke($x.r) } catch { }; $x.t.Dispose() })
  $grupo.Close()
  $json = @{ tipo = 'portal-red'; version = 1; red = $Red; fecha = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); equipos = $equipos } | ConvertTo-Json -Depth 8
  [IO.File]::WriteAllText($Salida, $json, (New-Object Text.UTF8Encoding $false))
  Write-Host "Listo: $($equipos.Count) equipos con puertos abiertos. Carga este archivo en el portal: $Salida"
}
