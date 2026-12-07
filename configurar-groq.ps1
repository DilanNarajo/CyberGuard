# Configura la llave de Groq en .env (sin mostrarla en pantalla) y reinicia CyberGuard.
# Uso:  & .\configurar-groq.ps1
Set-Location -Path $PSScriptRoot

$secure = Read-Host "Pega tu llave de Groq (no se vera en pantalla) y presiona Enter" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim() }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

if (-not $key.StartsWith("gsk_")) {
  Write-Host "La llave no empieza por gsk_. Revise que copio la llave completa de Groq." -ForegroundColor Red
  exit 1
}

$lines = Get-Content .env.example | ForEach-Object {
  if ($_ -match '^AI_PROVIDER=') { 'AI_PROVIDER=groq' }
  elseif ($_ -match '^GROQ_API_KEY=') { "GROQ_API_KEY=$key" }
  else { $_ }
}
Set-Content -Path .env -Value $lines -Encoding ascii
$key = $null
Write-Host ".env creado con la llave de Groq." -ForegroundColor Green

# Detener el servidor anterior que escucha en el puerto 3080 (si existe)
$conn = Get-NetTCPConnection -LocalPort 3080 -State Listen -ErrorAction SilentlyContinue
foreach ($c in $conn) {
  Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
  Write-Host "Servidor anterior detenido (PID $($c.OwningProcess))."
}
Start-Sleep -Seconds 1

Write-Host "Iniciando CyberGuard... (Ctrl+C para detener)" -ForegroundColor Cyan
npm start
