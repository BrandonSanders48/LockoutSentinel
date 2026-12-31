# All four simulated servers must reach the barrier before any can finish.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart

function Get-ADDomain {
    [pscustomobject]@{ ReplicaDirectoryServers=@('dc1.test','dc2.test','dc3.test'); ReadOnlyReplicaDirectoryServers=@('dc4.test','dc2.test') }
}
$init=[System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$search={
    param([switch]$UsersOnly,[switch]$LockedOut,$Server,$Credential)
    if (!$UsersOnly -or !$LockedOut) { throw 'Wrong account scope' }
    if ($Credential.Barrier) {
        [void]$Credential.Barrier.Signal()
        if (!$Credential.Barrier.Wait(7000)) { throw 'Readers did not overlap' }
    }
    if ($Credential.Offline -contains $Server) { throw 'Simulated outage' }
    if ($Server -in 'dc2.test','dc4.test') {
        [pscustomobject]@{ SID='S-1-5-21-123-456-789-1001'; SamAccountName='testuser' }
    }
}
$users={
    param($LDAPFilter,$Properties,$Server,$Credential)
    if ($Credential.Offline -contains $Server) { throw 'Simulated outage' }
    $n=[int]$Server.Substring(2,1)
    [pscustomobject]@{
        SID='S-1-5-21-123-456-789-1001'; SamAccountName='testuser'
        LockedOut=($n -in 2,4)
    }
}
$init.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Search-ADAccount',$search.ToString()))
$init.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Get-ADUser',$users.ToString()))
$pool=[runspacefactory]::CreateRunspacePool(1,4,$init,$Host)
$barrier=[Threading.CountdownEvent]::new(4)
try {
    $pool.Open()
    $state.DirectoryPool=$pool
    $state.Pdc='dc1.test'
    $state.Credential=@{Time=(Get-Date).AddMinutes(-10);Barrier=$barrier;Offline=@()}
    $req=New-Request Live
    $req.Controllers=@(Get-ControllerList $req.Domain $req.Credential)
    function Get-ADDomain { throw 'Live queries must reuse discovered DCs' }
    $data=Get-LockedUsers $req
    if ($data.Coverage -ne 4 -or $barrier.CurrentCount -ne 0) { throw "Concurrent reads failed. $($data.Health.Detail)" }
    'OK   All four workers overlapped'
    if ($data.Accounts.Count -ne 1 -or $data.Accounts[0].State -ne 'Mixed' -or ($data.Accounts[0].Servers -join ',') -ne 'dc2.test,dc4.test') { throw 'Incorrect merge' }
    'OK   Two non-PDC locks merge into one row with both servers'
    $events=@(foreach ($n in 1..4) {
        [pscustomobject]@{ Sid=$data.Accounts[0].Sid; Computer="dc$n.test"; Time=$state.Credential.Time.AddMinutes($n) }
    })
    $rows=@(Get-LockoutSummary $events)
    if ($rows.Count -ne 1 -or $rows[0].Latest.Computer -ne 'dc4.test' -or $rows[0].Total -ne 4) { throw 'Incorrect history' }
    'OK   Most recent event wins across four DCs'
    $failures=[Collections.Generic.List[string]]::new()
    $found=@{}
    $states=Get-DisplayStates $data.Accounts $req $failures $data.Servers $found
    if ($failures.Count -or $states[$data.Accounts[0].Sid] -ne 'Mixed' -or $found[$data.Accounts[0].Sid].Count -ne 2) { throw 'Batched lookup failed' }
    'OK   Status for event rows checks all controllers'
    $req.Credential.Barrier=$null
    $req.Credential.Offline=@('dc1.test','dc3.test')
    $partial=Get-LockedUsers $req
    if (!$partial.Partial -or $partial.Coverage -ne 2 -or $partial.Accounts[0].State -ne 'Locked' -or $partial.Accounts[0].OtherServers.Count) { throw 'Outage misclassified' }
    'OK   Unavailable servers are excluded from comparisons'
    $req.Credential.Offline=$data.Servers
    $failed=Get-LockedUsers $req
    if (!$failed.LiveError -or $failed.Coverage) { throw 'Missing failure state' }
    'OK   All four failures reported'
} finally {
    $pool.Dispose()
    $barrier.Dispose()
}
