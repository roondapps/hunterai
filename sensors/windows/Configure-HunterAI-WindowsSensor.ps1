# Configure credentials for the HunterAI Windows sensor.
# DPAPI protects the token strings for the current Windows user account.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$baseUrl = Read-Host "HunterAI base URL (HTTPS required; localhost HTTP allowed)"
$uri = [Uri]$baseUrl
if ($uri.Scheme -ne "https" -and -not ($uri.Scheme -eq "http" -and ($uri.IsLoopback -or $uri.Host -eq "localhost"))) {
    throw "Use HTTPS. HTTP is allowed only for localhost/loopback development."
}
if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
    throw "URL must not contain credentials, query strings, or fragments."
}
$sensorId = Read-Host "Sensor ID (exactly as enrolled in HunterAI)"
if ($sensorId -notmatch '^[A-Za-z0-9_.:-]{1,128}$') { throw "Invalid sensor ID." }

$apiToken = Read-Host "HunterAI API token" -AsSecureString
$sensorToken = Read-Host "One-time sensor token from enrollment" -AsSecureString
if ($apiToken.Length -lt 16 -or $sensorToken.Length -lt 32) { throw "Token length is invalid." }

$directory = Join-Path $env:LOCALAPPDATA "HunterAI"
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$configPath = Join-Path $directory "windows-sensor-config.json"
$config = @{
    base_url = $uri.GetLeftPart([UriPartial]::Authority).TrimEnd("/")
    sensor_id = $sensorId
    api_token_dpapi = ConvertFrom-SecureString $apiToken
    sensor_token_dpapi = ConvertFrom-SecureString $sensorToken
}
$temp = "$configPath.tmp"
$config | ConvertTo-Json | Set-Content -LiteralPath $temp -Encoding UTF8
Move-Item -LiteralPath $temp -Destination $configPath -Force
Write-Host "Configuration saved to $configPath"
Write-Host "Tokens are DPAPI-encrypted for this Windows user. Run the collector and its scheduled task as this same account."
