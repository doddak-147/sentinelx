[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AgentAssembly,
    [Parameter(Mandatory)][string]$FixtureExecutable,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$EtwAssembly,
    [string]$Dotnet = 'dotnet',
    [ValidateRange(1024, 65535)][int]$SinkPort = 18080
)

$ErrorActionPreference = 'Stop'
$channel = 'Microsoft-Windows-Sysmon/Operational'
try {
    $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
    if (-not $log.IsEnabled) { throw 'Sysmon Operational channel is disabled.' }
}
catch {
    throw 'An enabled, readable Sysmon Operational channel is required on the approved lab VM.'
}

$agent = (Resolve-Path -LiteralPath $AgentAssembly).Path
$fixture = (Resolve-Path -LiteralPath $FixtureExecutable).Path
if ([IO.Path]::GetFileName($fixture) -ne 'SentinelX.Fixture.exe') {
    throw 'Use the SentinelX lab fixture executable.'
}
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Choose a new output directory.' }
New-Item -Path $output -ItemType Directory | Out-Null
$fixtureData = Join-Path $output 'FixtureData'
New-Item -Path $fixtureData -ItemType Directory | Out-Null
$policy = Join-Path $output 'capture-policy.json'
$spool = Join-Path $output 'capture.db'

@{
    fixture_image = $fixture
    fixture_file_root = $fixtureData
    sink_port = $SinkPort
    boot_id = [guid]::NewGuid().ToString('D')
    classify_fixture_as_user_writable = $true
} | ConvertTo-Json | Set-Content -LiteralPath $policy -Encoding UTF8NoBOM

function Invoke-CaptureCli {
    $result = & $Dotnet $agent @args
    if ($LASTEXITCODE -ne 0) { throw 'SentinelX capture command failed.' }
    $result
}

function Invoke-LabFixture([string]$Action) {
    $result = & $fixture $Action $fixtureData $SinkPort
    if ($LASTEXITCODE -ne 0) { throw "Lab fixture failed for $Action." }
    $result | ConvertFrom-Json
}

$initialized = Invoke-CaptureCli init $spool | ConvertFrom-Json
$etw = $null
$trace = $null
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $SinkPort)
try {
    $listener.Start()
    if ($EtwAssembly) {
        $start = [Diagnostics.ProcessStartInfo]::new($Dotnet)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.ArgumentList.Add((Resolve-Path -LiteralPath $EtwAssembly).Path)
        $start.ArgumentList.Add('fixture-etw')
        $etw = [Diagnostics.Process]::Start($start)
        $ready = $etw.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult()
        if ($ready -cne 'fixture-etw-ready') { throw 'The fixture ETW session could not start.' }
    }
    $launchedAt = [DateTimeOffset]::UtcNow
    $positive = Invoke-LabFixture 'both'
    $fileOnly = Invoke-LabFixture 'file'
    $connectOnly = Invoke-LabFixture 'connect'
    if ($etw) {
        if (-not $etw.WaitForExit(26000) -or $etw.ExitCode -ne 0) { throw 'Incomplete ETW capture.' }
        $trace = $etw.StandardOutput.ReadToEnd() | ConvertFrom-Json
        $expectedMarkers = @("$($positive.pid)/3", "$($fileOnly.pid)/1", "$($connectOnly.pid)/2")
        $markers = @($trace.markers | ForEach-Object { "$($_.pid)/$($_.action)" })
        if ($trace.lost -ne 0 -or (Compare-Object -ReferenceObject $expectedMarkers -DifferenceObject $markers)) {
            throw 'ETW markers differ from the fixture launcher journal.'
        }
        $trace | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $output 'fixture-etw.json') -Encoding UTF8NoBOM
    }
    for ($connection = 0; $connection -lt 2; $connection++) {
        $client = $listener.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult()
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 5000
            $reader = [IO.StreamReader]::new($stream)
            try {
                if ($reader.ReadLine() -cne 'SentinelX lab fixture') { throw 'Unexpected lab TCP payload.' }
            }
            finally { $reader.Dispose() }
        }
        finally { $client.Dispose() }
    }
}
finally {
    $listener.Stop()
    if ($etw) {
        if (-not $etw.HasExited) { $null = $etw.WaitForExit(26000) }
        $etw.Dispose()
    }
}

$actors = @($positive.pid, $fileOnly.pid, $connectOnly.pid)
if (@($actors | Sort-Object -Unique).Count -ne 3) { throw 'Fixture process IDs were not distinct.' }
$runs = @($positive, $fileOnly, $connectOnly)
$runs | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $output 'fixture-journal.json') -Encoding UTF8NoBOM

# The first CLI process commits only one native bookmark. Further processes must resume it.
$first = Invoke-CaptureCli sysmon-channel $spool $policy 1 | ConvertFrom-Json
$complete = $false
for ($pass = 0; $pass -lt 10; $pass++) {
    $capture = Invoke-CaptureCli sysmon-channel $spool $policy | ConvertFrom-Json
    $rows = @(Invoke-CaptureCli peek $spool | ForEach-Object { ConvertFrom-Json -InputObject $_ -DateKind String })
    $scoped = @($rows | Where-Object {
        $_.process.pid -in $actors -and [DateTimeOffset]::Parse($_.event_time) -ge $launchedAt
    })
    if (@($scoped | Where-Object type -eq 'process.exit').Count -eq 3 -and
        @($scoped | Where-Object type -eq 'network.connect').Count -eq 2) {
        $complete = $true
        break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $complete) { throw 'Expected Sysmon evidence is incomplete. Check Event 3 and the VM filter.' }
if ($first.examined -ne 1 -or @($scoped.source.record_id | Sort-Object -Unique).Count -ne $scoped.Count) {
    throw 'The native bookmark resume or record ID uniqueness check failed.'
}

foreach ($run in $runs) {
    $observations = @($scoped | Where-Object { $_.process.pid -eq $run.pid })
    $expected = @('process.start')
    if ($run.action -ne 'connect') { $expected += 'file.create' }
    if ($run.action -ne 'file') { $expected += 'network.connect' }
    $expected += 'process.exit'
    if (Compare-Object -ReferenceObject $expected -DifferenceObject @($observations.type)) {
        throw "Unexpected Sysmon event set for $($run.action)."
    }
    if (@($observations.process.source_guid | Sort-Object -Unique).Count -ne 1 -or
        @($observations.boot_id | Sort-Object -Unique).Count -ne 1 -or
        $observations[0].boot_id -eq [guid]::Empty.ToString('D')) {
        throw "Sysmon process or boot identity could not be confirmed for $($run.action)."
    }
}

[pscustomobject]@{
    data_class = 'approved-device'
    native_records = $scoped.Count
    etw_markers = if ($trace) { $trace.markers.Count } else { $null }
    etw_lost = if ($trace) { $trace.lost } else { $null }
    source_record_ids = @($scoped.source.record_id)
    first_bookmark = $first.source_record_id
    last_bookmark = $capture.source_record_id
    stream_id = $initialized.stream_id
    spool = $spool
} | ConvertTo-Json -Depth 4 | Tee-Object -FilePath (Join-Path $output 'observation.json')
