# Windows integration smoke test. Requires a built host and a matching CEF runtime, no game.
param(
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [string]$HostExe = "$PSScriptRoot\..\bin\Release\cefhost\Dalamud.CEFHost.exe"
)

$ErrorActionPreference = 'Stop'
$runtime = (Resolve-Path -LiteralPath $RuntimeDirectory).Path
foreach ($mode in 'pipe-eof', 'parent-exit', 'missing-parent') {
    $name = 'WebViewTest_' + [Guid]::NewGuid().ToString('N')
    $cache = Join-Path ([IO.Path]::GetTempPath()) $name
    $pipe = [IO.Pipes.NamedPipeServerStream]::new($name, 'InOut', 1, 'Byte', 'Asynchronous')
    $parent = $null
    $process = $null
    try {
        $owner = $PID
        if ($mode -eq 'parent-exit') {
            $parent = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 45'
            $owner = $parent.Id
        } elseif ($mode -eq 'missing-parent') {
            $owner = [int]::MaxValue
        }

        $arguments = '--pipe {0} --parent-pid {1} --cache "{2}" --cef-dir "{3}"' -f $name, $owner, $cache, $runtime
        $process = Start-Process $HostExe -WindowStyle Hidden -PassThru -ArgumentList $arguments
        if ($mode -ne 'missing-parent') {
            if (!$pipe.WaitForConnectionAsync().Wait(15000)) { throw 'Host did not connect' }
            $reader = [IO.StreamReader]::new($pipe)
            $writer = [IO.StreamWriter]::new($pipe, [Text.UTF8Encoding]::new($false))
            $writer.AutoFlush = $true
            $writer.WriteLine('{"op":"create","id":"test","width":256,"height":192,"frameRate":30,"backgroundColorRgba":0,"initScript":null}')
            $writer.WriteLine('{"op":"navigateHtml","id":"test","html":"<html><body>Shutdown test</body></html>"}')
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            do {
                $line = $reader.ReadLineAsync()
                if (!$line.Wait(10000) -or !$line.Result -or $deadline.Elapsed.TotalSeconds -gt 10) {
                    throw 'No frame before shutdown'
                }
                $eventData = $line.Result | ConvertFrom-Json
            } until ($eventData.op -eq 'frame')
            Write-Host "$mode frame accelerated=$($eventData.accelerated)"
            if ($parent) { $parent.Kill() } else { $pipe.Dispose() }
        }

        if (!$process.WaitForExit(17000) -or $process.ExitCode -ne 0) {
            throw "$mode failed to shut down cleanly"
        }
        if (!(Select-String -LiteralPath "$cache\cefhost.log" -SimpleMatch 'cef.shutdown complete' -Quiet)) {
            throw "$mode did not finish Cef.Shutdown"
        }
        Write-Host "$mode passed"
    } finally {
        $pipe.Dispose()
        foreach ($child in $parent, $process) {
            if (!$child) { continue }
            if (!$child.HasExited) { $child.Kill(); $child.WaitForExit() }
            $child.Dispose()
        }
        if ((Test-Path -LiteralPath $cache) -and
            (Resolve-Path -LiteralPath $cache).Path -eq [IO.Path]::GetFullPath($cache)) {
            Remove-Item -LiteralPath $cache -Recurse -Force
        }
    }
}
