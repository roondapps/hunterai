# HunterAI Windows Endpoint Collector
# Reads selected Windows Event Log metadata and sends it to an enrolled HunterAI sensor.
# No command lines, credentials, file contents, or raw XML are transmitted.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$BaseUrl = $env:HUNTERAI_BASE_URL
$ApiToken = $env:HUNTERAI_API_TOKEN
$SensorToken = $env:HUNTERAI_SENSOR_TOKEN
$SensorId = $env:HUNTERAI_SENSOR_ID
$StatePath = if ($env:HUNTERAI_SENSOR_STATE) { $env:HUNTERAI_SENSOR_STATE } else { Join-Path $env:LOCALAPPDATA "HunterAI\windows-sensor-state.json" }
$ConfigPath = Join-Path $env:LOCALAPPDATA "HunterAI\windows-sensor-config.json"
$PollSeconds = 15
$MaxEventsPerChannel = 500

function Convert-SecureStringToPlainText([Security.SecureString]$Value) {
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

if (([string]::IsNullOrWhiteSpace($BaseUrl) -or [string]::IsNullOrWhiteSpace($ApiToken) -or [string]::IsNullOrWhiteSpace($SensorToken) -or [string]::IsNullOrWhiteSpace($SensorId)) -and (Test-Path -LiteralPath $ConfigPath)) {
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace($BaseUrl)) { $BaseUrl = [string]$config.base_url }
    if ([string]::IsNullOrWhiteSpace($SensorId)) { $SensorId = [string]$config.sensor_id }
    if ([string]::IsNullOrWhiteSpace($ApiToken) -and $config.api_token_dpapi) {
        $ApiToken = Convert-SecureStringToPlainText (ConvertTo-SecureString ([string]$config.api_token_dpapi))
    }
    if ([string]::IsNullOrWhiteSpace($SensorToken) -and $config.sensor_token_dpapi) {
        $SensorToken = Convert-SecureStringToPlainText (ConvertTo-SecureString ([string]$config.sensor_token_dpapi))
    }
}

if ([string]::IsNullOrWhiteSpace($BaseUrl) -or [string]::IsNullOrWhiteSpace($ApiToken) -or [string]::IsNullOrWhiteSpace($SensorToken) -or [string]::IsNullOrWhiteSpace($SensorId)) {
    throw "Configure the sensor with Configure-HunterAI-WindowsSensor.ps1 or set all HUNTERAI_* environment variables."
}

$BaseUri = [Uri]$BaseUrl
if ($BaseUri.Scheme -ne "https" -and -not ($BaseUri.Scheme -eq "http" -and ($BaseUri.IsLoopback -or $BaseUri.Host -eq "localhost"))) {
    throw "Collector requires HTTPS. HTTP is allowed only for localhost/loopback development."
}
if (-not [string]::IsNullOrEmpty($BaseUri.UserInfo) -or -not [string]::IsNullOrEmpty($BaseUri.Query) -or -not [string]::IsNullOrEmpty($BaseUri.Fragment)) {
    throw "HUNTERAI_BASE_URL must not contain credentials, query strings, or fragments."
}
$BaseUrl = $BaseUri.GetLeftPart([UriPartial]::Authority).TrimEnd("/")

$Channels = @(
    @{
        Name = "Microsoft-Windows-Sysmon/Operational"
        Ids = @(1, 3, 11, 4)
    },
    @{
        Name = "Security"
        Ids = @(1102, 4719)
    }
)

function Save-State([hashtable]$State) {
    $directory = Split-Path -Parent $StatePath
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    $temporary = "$StatePath.tmp"
    $State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Move-Item -LiteralPath $temporary -Destination $StatePath -Force
}

function Load-State {
    if (Test-Path -LiteralPath $StatePath) {
        try {
            $raw = Get-Content -LiteralPath $StatePath -Raw
            $parsed = ConvertFrom-Json -InputObject $raw
            $result = @{}
            foreach ($property in $parsed.PSObject.Properties) {
                $result[$property.Name] = [long]$property.Value
            }
            return $result
        } catch {
            throw "Sensor checkpoint file is invalid. Preserve it for review; do not reset it silently."
        }
    }
    return @{}
}

function Get-EventFields([System.Diagnostics.Eventing.Reader.EventRecord]$Event) {
    $xml = [xml]$Event.ToXml()
    $fields = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        if ($null -ne $node.Name -and $node.Name -ne "") {
            $fields[[string]$node.Name] = [string]$node.'#text'
        }
    }
    return $fields
}

function Convert-Event([System.Diagnostics.Eventing.Reader.EventRecord]$Event) {
    $fields = Get-EventFields -Event $Event
    $eventType = $null
    $processName = $null
    $processId = $null
    $details = @{
        source_event_id = "$($Event.LogName):$($Event.RecordId)"
        source_channel = [string]$Event.LogName
        source_event_code = [string]$Event.Id
    }

    if ($Event.LogName -eq "Microsoft-Windows-Sysmon/Operational") {
        switch ($Event.Id) {
            1 {
                $eventType = "process_start"
                $processName = if ($fields["Image"]) { Split-Path -Leaf $fields["Image"] } else { $null }
                $processId = $fields["ProcessId"]
                if ($fields["ParentImage"]) { $details["parent_process"] = $fields["ParentImage"] }
                if ($fields["Image"]) { $details["process_path"] = $fields["Image"] }
            }
            3 {
                $eventType = "network_connection"
                $processName = $fields["Image"]
                $processId = $fields["ProcessId"]
                if ($fields["DestinationIp"]) { $details["remote_ip"] = $fields["DestinationIp"] }
                if ($fields["DestinationHostname"]) { $details["remote_domain"] = $fields["DestinationHostname"] }
                if ($fields["Image"]) { $details["process_path"] = $fields["Image"] }
            }
            11 {
                $eventType = "file_change"
                $processName = $fields["Image"]
                $processId = $fields["ProcessId"]
                if ($fields["TargetFilename"]) { $details["file_path"] = $fields["TargetFilename"] }
                if ($fields["Image"]) { $details["process_path"] = $fields["Image"] }
            }
            4 {
                $eventType = "security_control_change"
            }
        }
    } elseif ($Event.LogName -eq "Security" -and ($Event.Id -eq 1102 -or $Event.Id -eq 4719)) {
        $eventType = "security_control_change"
    }

    if (-not $eventType) { return $null }
    foreach ($key in @("file_path", "process_path", "parent_process")) {
        if ($details.ContainsKey($key) -and $details[$key].Length -gt 1024) {
            $details[$key] = $details[$key].Substring(0, 1024)
        }
    }
    foreach ($key in @("remote_domain", "source_channel", "source_event_id", "source_event_code")) {
        if ($details.ContainsKey($key) -and $details[$key].Length -gt 255) {
            $details[$key] = $details[$key].Substring(0, 255)
        }
    }
    if ($processName -and $processName.Length -gt 255) {
        $processName = $processName.Substring(0, 255)
    }
    if ($processId) {
        $parsedPid = 0
        if ([int]::TryParse([string]$processId, [ref]$parsedPid) -and $parsedPid -ge 0) {
            $processId = $parsedPid
        } else {
            $processId = $null
        }
    } else {
        $processId = $null
    }

    return @{
        sensor_id = $env:HUNTERAI_SENSOR_ID
        platform = "windows"
        hostname = $env:COMPUTERNAME
        event_type = $eventType
        event_time = $Event.TimeCreated.ToUniversalTime().ToString("o")
        process_name = $processName
        process_id = $processId
        details = $details
    }
}

function Send-Event([hashtable]$Payload) {
    $headers = @{
        "X-HunterAI-Token" = $ApiToken
        "X-HunterAI-Sensor-Token" = $SensorToken
    }
    $json = $Payload | ConvertTo-Json -Depth 6 -Compress
    Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/v1/sensors/events" -Headers $headers -ContentType "application/json" -Body $json -TimeoutSec 20 | Out-Null
}

$env:HUNTERAI_SENSOR_ID = $SensorId

$state = Load-State
# First run establishes a current checkpoint and deliberately does not upload historical logs.
foreach ($channel in $Channels) {
    if (-not $state.ContainsKey($channel.Name)) {
        try {
            $latest = Get-WinEvent -LogName $channel.Name -MaxEvents 1 -ErrorAction Stop
            $state[$channel.Name] = [long]$latest.RecordId
        } catch {
            if ($channel.Name -eq "Microsoft-Windows-Sysmon/Operational") {
                Write-Warning "Sysmon log is unavailable. Install/configure Sysmon before expecting process, file, or network telemetry."
            }
            $state[$channel.Name] = 0
        }
    }
}
Save-State -State $state

Write-Host "HunterAI Windows sensor started. Historical events are not uploaded."
while ($true) {
    foreach ($channel in $Channels) {
        try {
            $batchCount = 0
            do {
                $checkpoint = [long]$state[$channel.Name]
                $idFilter = ($channel.Ids | ForEach-Object { "EventID=$_" }) -join " or "
                $xpath = "*[System[($idFilter) and (EventRecordID > $checkpoint)]]"
                $events = @(Get-WinEvent -LogName $channel.Name -FilterXPath $xpath -Oldest -MaxEvents $MaxEventsPerChannel -ErrorAction SilentlyContinue |
                    Sort-Object RecordId)

                foreach ($event in $events) {
                    $payload = Convert-Event -Event $event
                    if ($null -ne $payload) {
                        Send-Event -Payload $payload
                    }
                    # Advance only after successful processing/transmission.
                    $state[$channel.Name] = [long]$event.RecordId
                    Save-State -State $state
                }
                $batchCount++
                # Drain at most 10 batches per channel per cycle; continue next cycle if backlog remains.
            } while ($events.Count -eq $MaxEventsPerChannel -and $batchCount -lt 10)
        } catch {
            # Keep the last committed checkpoint. Retry on the next poll.
            Write-Warning "Collector could not process channel '$($channel.Name)': $($_.Exception.Message)"
        }
    }
    Start-Sleep -Seconds $PollSeconds
}
