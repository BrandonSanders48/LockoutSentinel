# Repeatable comparison of network waiting time. All directory and log reads are local mocks.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart
function Get-ADDomain {
    [pscustomobject]@{ ReplicaDirectoryServers=@('dc1.test','dc2.test','dc3.test','dc4.test') }
}
function Read-SecurityEvents {
    param($Computer,$Id,$Since,$Credential,$Limit)
    Start-Sleep -Milliseconds 250
    if ($Computer -eq 'dc1.test') {
        foreach ($i in 1..10) {
            [pscustomobject]@{Computer=$Computer;Key="$i";Time=Get-Date;Fields=@{
                TargetUserName="user$i";TargetDomainName='PC';TargetSid="S-1-5-21-123-456-789-$i"
            }}
        }
    }
}
function Get-ADUser {
    param($Identity,$LDAPFilter)
    Start-Sleep -Milliseconds 50
    $ids=if ($Identity) { $Identity } else { 1..10 | ForEach-Object { "S-1-5-21-123-456-789-$_" } }
    foreach ($id in $ids) { [pscustomobject]@{SID=$id;LockedOut=$true} }
}
$state.Servers=@('radius1.test','radius2.test')
try {
    if (Get-Command New-LogPool -ErrorAction SilentlyContinue) { $state.LogPool=New-LogPool }
    foreach ($pass in 1..3) {
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $data=Get-MonitorSnapshot (New-Request Scan)
        $timer.Stop()
        if ($data.Health.Count -ne 6 -or @($data.Health | Where-Object Status -ne 'Online').Count -or
            @($data.Events | Where-Object State -eq 'Locked').Count -ne 10) {
            $data.Health | Format-Table
            throw 'Scan results incorrect'
        }
        $state.Cache=$data.Cache
        "Scan $pass took $($timer.ElapsedMilliseconds) ms"
    }
} finally { if ($state.LogPool) { $state.LogPool.Dispose() } }
