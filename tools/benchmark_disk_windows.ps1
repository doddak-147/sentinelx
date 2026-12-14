param([Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][string]$Drive)

$ErrorActionPreference = 'Stop'
$previous = $null
while ($true) {
    $disk = Get-CimInstance -ClassName Win32_PerfRawData_PerfDisk_PhysicalDisk |
        Where-Object { $_.Name.Split() -contains $Drive }
    if (@($disk).Count -ne 1) {
        throw 'The temporary drive must map to one Windows physical disk counter.'
    }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    if ($null -eq $previous) {
        Write-Output 'disk-ready'
    } else {
        $ticks = [double]$disk.Timestamp_PerfTime - $previous.disk.Timestamp_PerfTime
        $frequency = [double]$disk.Frequency_PerfTime
        $clock100ns = [double]$disk.Timestamp_Sys100NS - $previous.disk.Timestamp_Sys100NS
        $writes = [long]$disk.DiskWritesPerSec - $previous.disk.DiskWritesPerSec
        # PERF_AVERAGE_TIMER uses a 32-bit numerator and a 32-bit operation count.
        $operationTicks = ([long]$disk.AvgDiskSecPerWrite - $previous.disk.AvgDiskSecPerWrite + 4294967296) % 4294967296
        $operations = ([long]$disk.AvgDiskSecPerWrite_Base - $previous.disk.AvgDiskSecPerWrite_Base + 4294967296) % 4294967296
        $queued = [double]$disk.AvgDiskWriteQueueLength - $previous.disk.AvgDiskWriteQueueLength
        if ($ticks -gt 0 -and $frequency -gt 0 -and $clock100ns -gt 0 -and $writes -ge 0 -and $queued -ge 0) {
            [ordered]@{
                start_unix_ms = $previous.now
                end_unix_ms = $now
                writes_per_second = [Math]::Round($writes * $frequency / $ticks, 3)
                average_write_queue = [Math]::Round($queued / $clock100ns, 3)
                average_write_latency_ms = if ($operations -gt 0) {
                    [Math]::Round(1000.0 * $operationTicks / $frequency / $operations, 4)
                } else { $null }
            } | ConvertTo-Json -Compress
        }
    }
    $previous = @{ disk = $disk; now = $now }
    Start-Sleep -Milliseconds 1000
}
