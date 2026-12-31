param([string]$Preview)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart
[Windows.Forms.Application]::EnableVisualStyles()
$script:checks=0
function Assert-Test($Condition, $Description) {
    if (!$Condition) { throw "Failed - $Description" }
    $script:checks++
    "OK   $Description"
}
$script:now=Get-Date
$script:sid='S-1-5-21-123-456-789-1001'
$script:unlocks=0
$state.Servers=@('radius01.demo.test')
$state.Pdc='dc01.demo.test'
$state.Domain='demo.test'
$state.Credential=[pscustomobject]@{UserName='DEMO\operator'}
$state.Audit=Join-Path $env:TEMP ("LockoutSentinel-{0}.jsonl" -f [guid]::NewGuid())
function Get-ADDomain { [pscustomobject]@{ ReplicaDirectoryServers=@('dc01.demo.test','dc02.demo.test') } }
function Search-ADAccount {
    param([switch]$LockedOut,[switch]$UsersOnly,$Server)
    if (!$LockedOut -or !$UsersOnly -or $Server -notin 'dc01.demo.test','dc02.demo.test') { throw 'Incorrect search scope' }
    foreach ($pair in @(@('jlee',1001),@('schen',1003),@('tgray',1005),@('rlopez',1006))) {
        if ($Server -eq 'dc01.demo.test' -and $pair[1] -eq 1006) { continue }
        [pscustomobject]@{ SamAccountName=$pair[0]; SID="S-1-5-21-123-456-789-$($pair[1])" }
    }
}
function Get-ADUser {
    param($Identity,$LDAPFilter,$Properties)
    if ($script:cancelDuringRead) { $state.Active.Clear() }
    if ($script:noStatus) { throw 'Account lookup failed' }
    if ($LDAPFilter) {
        $script:batchFilter=$LDAPFilter
        $script:batchCalls++
        foreach ($n in 1001..1005) {
            [pscustomobject]@{SID="S-1-5-21-123-456-789-$n"; LockedOut=($n -notin 1002,1004); SamAccountName='jlee'}
        }
        return
    }
    [pscustomobject]@{SID=$Identity; LockedOut=(!$script:clear -and $Identity -notmatch '100[24]$'); SamAccountName='jlee'}
}
function Unlock-ADAccount {
    param($Identity,$Server,$Confirm)
    if ($Identity -ne $script:sid -or $Server -ne $state.Pdc) { throw 'Unexpected target' }
    if ($script:denied) { throw 'Denied' }
    $script:unlocks++
}
function Read-SecurityEvents {
    param($Computer,$Id,$Since)
    if ($script:offline) { throw 'Offline' }
    if ($Id -eq 6273) {
        [pscustomobject]@{ Key='radius-1'; Computer=$Computer; Time=$script:now.AddMinutes(-3); Fields=@{
            SubjectUserName='DEMO\jlee'; CallingStationID='00-11-22-33-44-55'; ReasonCode=16; Reason='Rejected'; ClientIPAddress='192.0.2.5'
        } }
        return
    }
    $names=@('jlee','mparker','schen','arivera','tgray','jlee')
    $hosts=@('RADIUS01','LAB-WS-12','FRONTDESK-04','VPN-GW','FINANCE-08','radius01.demo.test')
    for ($i=0;$i -lt 6;$i++) {
        if (($i%2 -eq 0) -ne ($Computer -like 'dc01*')) { continue }
        [pscustomobject]@{ Key="event-$i"; Time=$script:now.AddMinutes(-2-2*$i); Computer=$Computer; Fields=@{
            TargetUserName=$names[$i]; TargetDomainName=$hosts[$i]; TargetSid=($script:sid -replace '1001$',(1001+$i%5))
        } }
    }
}
function Save-Preview($Path=$Preview) {
    $canvas=[Windows.Forms.Panel]::new()
    $canvas.Size=$ui.Form.ClientSize
    $canvas.BackColor=$ui.Form.BackColor
    foreach ($control in @($ui.Form.Controls)) { $canvas.Controls.Add($control) }
    $canvas.CreateControl()
    $canvas.PerformLayout()
    $bitmap=[Drawing.Bitmap]::new($canvas.Width,$canvas.Height)
    $canvas.DrawToBitmap($bitmap,$canvas.ClientRectangle)
    $bitmap.Save($Path,[Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
    foreach ($control in @($canvas.Controls)) { $ui.Form.Controls.Add($control) }
    $canvas.Dispose()
}

try {
    $snapshot=Get-MonitorSnapshot (New-Request Scan)
    Assert-Test ($script:batchCalls -eq 2 -and ([regex]::Matches($script:batchFilter,'objectSid=')).Count -eq 5 -and
        $script:batchFilter.Contains('(objectSid=\01\05\00\00\00\00\00\05\15\00\00\00\7B\00\00\00\C8\01\00\00\15\03\00\00\E9\03\00\00)')) 'One binary SID query per DC for five unique accounts'
    Assert-Test ($snapshot.Events.Count -eq 6) 'Read and sort controller events'
    $first=$snapshot.Events[0]
    Assert-Test ($first.Kind -eq 'AD' -and $first.NpsHost -and $first.Caller -eq 'RADIUS01') 'An NPS caller does not change a 4740 into an NPS event'
    Assert-Test ($first.Matches.Count -eq 1 -and (Get-EventDetails $first) -match '00-11-22-33-44-55') 'Correlate 6273 and expose station ID'
    Assert-Test ((Get-AccountFromNpsEvent @{Fields=@{SubjectUserName='jlee@demo.test'}}) -eq 'jlee') 'Normalize UPN'
    Assert-Test ($first.Count -eq 2 -and $first.State -eq 'Locked') 'Count repeats separately from lock status'
    Set-Snapshot $snapshot
    $state.Message=''
    $req=New-Request Scan
    $req.Window=5
    $req.Ignored=@('mparker')
    $dedup=Get-MonitorSnapshot $req
    Assert-Test ($dedup.Events.Count -eq 5 -and $dedup.Events[0].Count -eq 1) 'Deduplicate overlapping scans, ignore users and respect repeat window'
    $live=Get-LockedUsers (New-Request Live)
    $state.Locked=$live.Accounts
    $state.LastLive=$live.Time
    $state.Controllers=$live.Servers
    $state.Coverage=$live.Coverage
    $state.DirectoryHealth=$live.Health
    Assert-Test ($live.Accounts[1].State -eq 'Mixed' -and $live.Accounts[1].Servers[0] -eq 'dc02.demo.test') 'Keep a lock reported only by a non-PDC server'
    Assert-Test ($script:batchCalls -eq 4 -and $live.Accounts.Count -eq 4) 'Live scans do not make additional lockout timestamp queries'
    $req=New-Request Live
    $req.Ignored=@('RLOPEZ')
    $filtered=Get-LockedUsers $req
    Assert-Test ($filtered.Accounts.Count -eq 3 -and $filtered.Excluded -eq 1) 'Explicit ignored list is respected and counted by live query'
    New-Dashboard
    Assert-Test ($ui.Grid.Rows.Count -eq 4 -and $ui.Metrics[0].Text -eq '4' -and $state.View -eq 'Locked') 'Default view includes accounts with no recent lockout event'
    Assert-Test ($ui.Grid.Rows[1].Tag.Account -eq 'rlopez' -and $ui.Grid.Rows[1].Cells[3].Value -eq '--') 'No invented time for a directory-only lockout'
    if ($Preview) { Save-Preview }
    Switch-View Records
    Assert-Test ($ui.Grid.Rows.Count -eq 5 -and $ui.Grid.Rows[1].Tag.Latest.State -eq 'Unlocked' -and $ui.Grid.Rows[0].Tag.Latest.Account -eq 'jlee') 'Show the latest event per account even for unlocked users'
    Assert-Test ($ui.Grid.Rows[0].Cells[3].Value -eq 2 -and $ui.Grid.Rows[0].Cells[4].Value -eq 'dc01.demo.test' -and $ui.Grid.Rows[1].Cells[4].Value -eq 'dc02.demo.test' -and $ui.Grid.Rows[1].Cells[5].Value -eq 'LAB-WS-12') 'Use event counts, recording DC and caller from actual events'
    Assert-Test ($ui.Scope.Text -match '5 accounts  /  6 AD lockout events' -and !$ui.Unlock.Enabled) 'Separate account and event totals in the read-only summary'
    Switch-View All
    Assert-Test ($ui.Grid.Rows.Count -eq 6) 'History remains separate from currently locked accounts'
    $state.Jobs.Scan=@{Start=Get-Date}
    Update-Footer
    Assert-Test $ui.Settings.Enabled 'Settings remains accessible during background scans'
    $state.Jobs.SignIn=@{Start=Get-Date}
    Update-Footer
    foreach ($button in @($ui.SignIn,$ui.Settings,$ui.Refresh,$ui.Temp,$ui.Unlock,$ui.Cancel)) {
        $bmp=[Drawing.Bitmap]::new($button.Width,$button.Height)
        $button.DrawToBitmap($bmp,$button.ClientRectangle)
        $bright=0
        for ($x=4;$x -lt $button.Width-4;$x++) {
            for ($y=5;$y -lt $button.Height-5;$y++) {
                if ($bmp.GetPixel($x,$y).GetBrightness() -gt 0.7) { $bright++ }
            }
        }
        $bmp.Dispose()
        Assert-Test (!$button.Enabled -and $bright -gt 15 -and $button.ForeColor.ToArgb() -eq [Drawing.Color]::White.ToArgb()) "White disabled text on $($button.Text)"
    }
    $state.Jobs.Remove('Scan')
    $state.Jobs.Remove('SignIn')
    Update-Footer
    Switch-View NPS
    Assert-Test ($ui.Grid.Rows.Count -eq 1 -and $ui.Grid.Rows[0].Tag.Key -eq 'radius-1' -and $ui.Grid.Rows[0].Cells[5].Value -eq 16) 'NPS shows each 6273 once even when two 4740s correlate'
    $ui.Grid.Rows[0].Selected=$true
    Update-Footer
    Assert-Test (!$ui.Unlock.Enabled -and !$ui.Temp.Enabled) 'NPS denials cannot trigger unlock actions'
    function Read-NpsRegistry($Server) {
        if ($Server -eq 'down') { throw 'Access denied' }
        if ($Server -eq 'off') { return [pscustomobject]@{Max=0; Reset=2880; Names=@()} }
        if ($Server -eq 'empty') { return [pscustomobject]@{Max=2; Reset=2880; Names=@()} }
        [pscustomobject]@{Max=2; Reset=2880; Names=@('DEMO:jlee','DEMO:ignore')}
    }
    $reg=New-Request Registry
    $reg.Servers=@('radius01','down','off','empty')
    $reg.Ignored=@('ignore')
    $state.RegistryRows=@(Get-NpsRegistryRows $reg)
    $state.View='Registry'
    Update-View
    Assert-Test ($ui.Grid.Rows.Count -eq 4 -and $state.RegistryRows[0].Account -eq 'DEMO\jlee' -and $state.RegistryRows[0].Status -eq 'Entries present') 'Read registry entries in parallel and filter ignored users'
    Assert-Test (($state.RegistryRows.Status -join ',') -eq 'Entries present,Unavailable,Disabled,No visible entries') 'Registry failures, disabled policies and empty keys remain distinct'
    $reg.OUs=@('OU=Finance,DC=demo,DC=test')
    $scoped=@(Get-NpsRegistryRows $reg)
    Assert-Test ($scoped[0].Account -eq '--' -and $scoped[0].Status -eq 'Partial') 'Unknown domain registry entries stay outside OU scope'
    Switch-View AD
    Assert-Test ($ui.Grid.Rows.Count -eq 6) 'AD events includes all lockouts'
    $ui.Search.Text='lab-ws'
    Assert-Test ($ui.Grid.Rows.Count -eq 1) 'Case-insensitive search'
    $ui.Search.Text='missing'
    Assert-Test (!$ui.Grid.Rows.Count) 'Empty results'
    Switch-View All
    $script:offline=$true
    Set-Snapshot (Get-MonitorSnapshot (New-Request Scan))
    Update-View
    Assert-Test ($ui.Status.Text -match 'Incomplete' -and $ui.Metrics[3].Text -eq '0 / 3') 'All log reads failed, persistent warning'
    Switch-View Records
    Assert-Test ($ui.Scope.Text -match 'unavailable') 'Missing DC logs never imply an empty history'
    Switch-View Servers
    Assert-Test ($ui.Grid.Rows.Count -eq 5 -and $ui.Grid.Rows[2].Tag.Detail -match 'Offline') 'Separate directory and event-log health per server'
    $script:offline=$false
    $script:noStatus=$true
    $unknown=Get-MonitorSnapshot (New-Request Scan)
    Assert-Test ($unknown.Events[0].State -eq 'Unknown' -and $unknown.Health.Count -eq 4) 'Failed directory lookup is not shown as unlocked'
    $script:noStatus=$false
    $req=New-Request Temporary
    $req.Items=@($first)
    $result=Invoke-AccountAction $req
    Assert-Test ($script:unlocks -eq 1 -and $result.Expires -gt (Get-Date).AddMinutes(29)) 'Start supervised unlock by SID'
    $temp=[pscustomobject]@{Account='jlee'; Sid=$script:sid; Expires=$result.Expires}
    $state.Active[$temp.Sid]=$temp
    $req.Items=@($temp); $req.Mode='Recheck'
    Switch-View Temporary
    Assert-Test ($ui.Grid.Rows.Count -eq 1 -and $ui.Grid.Rows[0].Cells[2].Value -match '^\d\d:\d\d$') 'Render temporary unlock countdown'
    $script:clear=$true
    [void](Invoke-AccountAction $req)
    Assert-Test ($script:unlocks -eq 1) 'Skip unlocked accounts'
    $script:clear=$false
    [void](Invoke-AccountAction $req)
    Assert-Test ($script:unlocks -eq 2) 'Recheck a relocked account'
    $script:cancelDuringRead=$true
    [void](Invoke-AccountAction $req)
    $script:cancelDuringRead=$false
    Assert-Test ($script:unlocks -eq 2) 'Cancellation during account lookup prevents unlock'
    $temp.Expires=(Get-Date).AddSeconds(-1)
    $state.Active[$temp.Sid]=$temp
    [void](Invoke-AccountAction $req)
    Invoke-Tick
    Assert-Test (!$state.Active.Count -and $script:unlocks -eq 2) 'Expire automatically'
    $script:denied=$true
    $req.Mode='Temporary'
    $result=Invoke-AccountAction $req
    Assert-Test (!$result.Expires -and $result.Result -eq 'Failed') 'Failed unlock cannot arm a timer'
    Switch-View Audit
    Assert-Test ($ui.Grid.Rows.Count -ge 4 -and $ui.Grid.Rows[0].Tag.Result -eq 'Failed') 'Audit success, cancellation, expiry and failure'
    $script:worker = { [pscustomobject]@{Name=(Get-AccountFromNpsEvent @{Fields=@{SubjectUserName=$request.TestName}})} }
    Start-Work Test @{ TestName='DEMO\offline' }
    $job=$state.Jobs.Test
    $data=@($job.Pipeline.EndInvoke($job.Handle))
    Assert-Test (!$job.Pipeline.HadErrors -and $data[0].Name -eq 'offline') 'Worker runs with isolated engine and request data'
    $job.Pipeline.Dispose()
    $state.Jobs.Remove('Test')
    $script:worker = {
        $ErrorActionPreference='Stop'
        function Get-ADDomain { [pscustomobject]@{ ReplicaDirectoryServers=@('dc.demo.test') } }
        function Read-SecurityEvents {
            if ($args[3].Fail -or $args[0] -eq 'down.demo.test') { throw 'Server unavailable' }
            if ($args[1] -eq 4740) {
                [pscustomobject]@{ Key='demo-5'; Computer=$args[0]; Time=Get-Date; Fields=@{
                    TargetUserName='jlee'; TargetDomainName='radius01'; TargetSid='S-1-5-21-123-456-789-1001'
                } }
            }
        }
        function Get-ADUser {
            param($Identity,$LDAPFilter)
            if ($LDAPFilter) { $Identity='S-1-5-21-123-456-789-1001' }
            [pscustomobject]@{ SID=$Identity; SamAccountName='jlee'; LockedOut=$true }
        }
        function Unlock-ADAccount { param($Confirm) }
        switch ($request.Mode) {
            'SignIn' { [pscustomobject]@{ Pdc='dc.demo.test'; Domain='demo.test'; Controllers=@('dc.demo.test') } }
            'Live' {
                function Search-ADAccount {
                    if ($request.Fail) { throw 'Directory offline' }
                    if (!$request.Empty) { [pscustomobject]@{SID='S-1-5-21-123-456-789-1006';SamAccountName='rlopez'} }
                }
                Get-LockedUsers $request
            }
            'Scan' { Get-MonitorSnapshot $request }
            default { Invoke-AccountAction $request }
        }
    }
    function Wait-OfflineWork($Slot) {
        $handle=$state.Jobs[$Slot].Handle
        if (!$handle -or !$handle.AsyncWaitHandle.WaitOne(10000)) { throw "Worker timed out $Slot" }
        Complete-Work $Slot
    }
    Switch-View All
    $state.LogPool=New-LogPool
    Start-SignIn $state.Credential $false
    Wait-OfflineWork SignIn
    Assert-Test ($state.Pdc -eq 'dc.demo.test') 'Simulate background sign-in'
    Start-Scan
    Wait-OfflineWork Live
    Switch-View Locked
    Assert-Test ($ui.Grid.Rows.Count -eq 1 -and $ui.Grid.Rows[0].Tag.Account -eq 'rlopez' -and !$state.LastScan) 'Live results arrive independently before log scan completion'
    Switch-View All
    Wait-OfflineWork Scan
    Assert-Test (!$state.ScanError -and $state.Events.Count -eq 1 -and $state.Events[0].Kind -eq 'AD' -and !$state.Denials.Count) 'NPS server name alone creates no denial in a background scan'
    $req=New-Request Scan
    $req.Servers=@('radius01.demo.test','down.demo.test')
    Start-Work Scan $req
    Wait-OfflineWork Scan
    Assert-Test ($state.Issues -eq 1 -and $ui.Metrics[3].Text -eq '2 / 3' -and
        $state.Events[0].State -eq 'Locked' -and ($state.Health | Where-Object Server -eq 'down.demo.test').Detail -match 'Server unavailable') 'Parallel scan isolates one host failure and preserves account status'
    $ui.Grid.Rows[0].Selected=$true
    $req=New-Request Temporary
    $req.Items=@($state.Events[0])
    Start-Work Action $req
    Wait-OfflineWork Action
    Assert-Test ($state.Active.Count -eq 1 -and !$state.ActionError) 'Arm timer from worker response'
    Start-Scan
    Wait-OfflineWork Live
    Wait-OfflineWork Scan
    Assert-Test ($ui.Grid.SelectedRows.Count -eq 1) 'Refresh preserves selection across scans'
    $req=New-Request Recheck
    $req.Items=@($state.Active.Values)
    Start-Work Action $req
    Wait-OfflineWork Action
    Read-Audit
    Assert-Test ($state.AuditRows[0].Action -eq 'Recheck' -and $state.AuditRows[0].Result -eq 'Unlocked') 'Automatic unlock checks synchronized state across runspaces'
    Stop-Temporary @($state.Active.Values) 'Canceled'
    Read-Audit
    Assert-Test (!$state.Active.Count -and $state.AuditRows[0].Result -eq 'Canceled') 'Record manual cancellation'
    $req=New-Request Scan
    $req.Credential=@{Fail=$true}
    Start-Work Scan $req
    Wait-OfflineWork Scan
    Switch-View Locked
    Assert-Test ($ui.Metrics[0].Text -eq '1' -and $ui.Grid.Rows.Count -eq 1 -and $ui.Status.Text -match 'Incomplete') 'Directory locks remain visible when all log reads fail'
    $req=New-Request Live
    $req.Fail=$true
    Start-Work Live $req
    Wait-OfflineWork Live
    Assert-Test ($ui.Metrics[0].Text -eq '--' -and $ui.Status.Text -match 'Directory offline' -and !$ui.Grid.Rows.Count) 'Directory failure is visibly different from zero locks'
    $req=New-Request Live
    $req.Empty=$true
    Start-Work Live $req
    Wait-OfflineWork Live
    Assert-Test ($ui.Metrics[0].Text -eq '0' -and !$state.LiveError) 'Successful empty directory result clears prior failure'
    $state.LogPool.Dispose()
    $state.LogPool=$null
    $req=New-Request Unlock
    $req.Items=@($first)
    $req.Audit=$null
    $script:denied=$false
    $result=Invoke-AccountAction $req
    Assert-Test ($result.Result -eq 'Failed' -and $script:unlocks -eq 2) 'Do not unlock if audit request cannot be recorded'
    $old=$snapshot.Cache['DC|dc01.demo.test'].Rows[0]
    $old.Time=(Get-Date).AddHours(-49)
    $snapshot.Cache['DC|dc01.demo.test'].Rows[1].Time=(Get-Date).AddHours(-47)
    $script:offline=$true
    $req=New-Request Scan
    $req.Cache=$snapshot.Cache
    $bounded=Get-MonitorSnapshot $req
    Assert-Test ($bounded.Events.Count -eq 5 -and $bounded.Events[-1].Time -lt (Get-Date).AddHours(-46)) 'Retain 47-hour lockouts and prune 49-hour ones during an outage'
    function Read-SecurityEvents {
        param($Computer,$Id,$Since,$Credential,$Limit)
        if ($Id -eq 6273) { $script:npsSince=$Since; return }
        if ($Computer -ne 'dc01.demo.test') { return }
        $script:dcSince=$Since
        if ($Limit) { throw 'DC lookback unexpectedly capped' }
        foreach ($n in 0..502) {
            $stamp=if ($n -eq 502) { $script:now.AddHours(-49) } else { $script:now.AddMinutes(-5*$n) }
            if ($stamp -lt $Since) { continue }
            [pscustomobject]@{ Key="demo-$n"; Computer=$Computer; Time=$stamp; Fields=@{
                TargetUserName='jlee'; TargetDomainName='RADIUS01'; TargetSid=$script:sid
            } }
        }
    }
    $req=New-Request Scan
    $req.Cache=@{}
    $req.Controllers=@('dc01.demo.test','dc02.demo.test')
    $full=Get-MonitorSnapshot $req
    Assert-Test ($req.Hours -eq 48 -and $full.Events.Count -eq 502 -and $full.Events[-1].Key -eq 'demo-501') 'Return more than 500 lockouts across two days'
    Assert-Test ([math]::Abs(((Get-Date)-$script:dcSince).TotalHours-48) -lt 0.01 -and ($script:dcSince-$script:npsSince).TotalMinutes -eq 15) 'Read 48 hours of lockouts plus NPS correlation margin'
    $req.Cache=$full.Cache
    $again=Get-MonitorSnapshot $req
    Assert-Test ($again.Events.Count -eq 502 -and $script:dcSince -gt (Get-Date).AddMinutes(-3)) 'Refresh incrementally while retaining two-day history without duplicates'
    $req.Hours=1
    $short=Get-MonitorSnapshot $req
    Assert-Test ($short.Events.Count -le 12 -and $short.Events.Count -gt 0) 'Honor shorter configured history'
    $summary=@(Get-LockoutSummary $short.Events)
    Assert-Test ($summary.Count -eq 1 -and $summary[0].Total -eq $short.Events.Count) 'Summary counts follow the selected time window'
    $sample=@(foreach ($i in 0..5) {
        $total=@(101,30,27,2,2,1)[$i]
        foreach ($j in 1..$total) {
            [pscustomobject]@{Sid="S-1-5-21-123-456-789-100$i"; Account="test$i"; Time=$script:now.AddMinutes($j); Computer="dc$j"}
        }
    })
    $summary=@(Get-LockoutSummary $sample)
    Assert-Test (($summary.Total -join ',') -eq '101,30,27,2,2,1' -and $summary[0].Latest.Computer -eq 'dc101') 'Group 163 out-of-order records into six accounts with the right latest server'

    # Replay interleaved workers using mock responses only.
    $script:worker={ $request.Response }
    $state.Options.Notify=$false
    $state.UnlockChecks=@{}
    $state.Pdc='dc01.demo.test'
    $state.Controllers=@($state.Pdc,'dc02.demo.test')
    $state.Health=@()
    $state.ScanError=$state.ActionError=''
    $state.Events=@($snapshot.Events | Where-Object Sid -eq $script:sid)
    $state.Records=@(Get-LockoutSummary $state.Events)
    $target=[pscustomobject]@{ Account='jlee'; Sid=$script:sid; State='Locked'; Key="Live|$script:sid"; Servers=$state.Controllers; OtherServers=@() }
    $state.Locked=@($target)
    Switch-View Locked
    function Send-MockLive($Accounts,$Partial=$false) {
        $req=New-Request Live
        $req.Response=[pscustomobject]@{ Accounts=$Accounts; Time=Get-Date; Coverage=2-[int]$Partial; Partial=$Partial; Health=@(); LiveError='' }
        Start-Work Live $req
        Wait-OfflineWork Live
    }
    foreach ($slot in 'Live','Scan') {
        $req=New-Request $slot
        $req.Response=[pscustomobject]@{ Accounts=@(); Events=@(); Time=Get-Date }
        Start-Work $slot $req
    }
    $req=New-Request Unlock
    $req.Response=[pscustomobject]@{ Item=$target; Sent=$true; Result='Unlocked' }
    Start-Work Action $req
    Wait-OfflineWork Action
    $ui.Grid.Rows[0].Selected=$true
    Update-Footer
    Assert-Test ($ui.Grid.Rows[0].Cells[1].Value -eq 'Checking' -and !$ui.Unlock.Enabled -and $state.Records[0].Latest.State -eq 'Checking') 'Show verification in progress and prevent repeated clicks'
    Wait-OfflineWork Scan
    Wait-OfflineWork Live
    Assert-Test ($state.Events.Count -eq 2 -and $state.Locked.Count -eq 1 -and $state.NextLive -le (Get-Date) -and $state.NextScan -le (Get-Date)) 'Ignore live and event results started before unlock'
    $mixed=[pscustomobject]@{ Account='jlee'; Sid=$script:sid; State='Mixed'; Key="Live|$script:sid"; Servers=@('dc02.demo.test'); OtherServers=@($state.Pdc) }
    Send-MockLive @($mixed)
    Assert-Test ($ui.Grid.Rows[0].Cells[1].Value -eq 'PDC clear' -and $state.UnlockChecks[$script:sid] -eq 2 -and $state.NextLive -le (Get-Date).AddSeconds(5)) 'Keep a remaining replica lock visible and retry promptly'
    Send-MockLive @() $true
    Assert-Test ($state.UnlockNotice -match 'unverified' -and $state.Records[0].Latest.State -eq 'Unknown' -and $state.UnlockChecks.Count -eq 1) 'Do not confirm an unlock with incomplete reads'
    Send-MockLive @()
    Assert-Test (!$ui.Grid.Rows.Count -and $ui.Metrics[0].Text -eq '0' -and $state.UnlockNotice -match '1 confirmed unlocked' -and !$state.UnlockChecks.Count) 'Clear verified unlocks from AD locks and count'
    Switch-View Records
    Assert-Test ($ui.Grid.Rows[0].Cells[1].Value -eq 'Unlocked' -and !$ui.Grid.Rows[0].Cells[6].Value) 'Last lockouts shows Unlocked without stale controllers'
    Switch-View AD
    Assert-Test ($ui.Grid.Rows.Count -eq 2 -and !@($state.Events | Where-Object State -ne 'Unlocked').Count) 'Keep historical events and refresh all rows for the SID'
    Switch-View Locked
    Send-MockLive @($mixed)
    Assert-Test ($ui.Grid.Rows.Count -eq 1 -and $state.Records[0].Latest.State -eq 'Mixed' -and !$state.UnlockNotice) 'A new lock reappears without a stale unlock message'
    Request-UnlockCheck @(@{Item=$mixed;Sent=$false;Result='Failed'})
    Assert-Test (!$state.UnlockChecks.Count -and $state.Locked[0].State -eq 'Mixed') 'Failed unlocks never remove the lock'
    Send-MockLive @()
    Assert-Test (!$ui.Grid.Rows.Count -and $state.Records[0].Latest.State -eq 'Unlocked') 'External unlocks clear the live list on refresh'
    Request-UnlockCheck @(@{Item=$mixed;Sent=$false;Result='Already clear'})
    foreach ($attempt in 1..4) { Send-MockLive @($mixed) }
    Assert-Test (!$state.UnlockChecks.Count -and $ui.Grid.Rows.Count -eq 1 -and $state.UnlockNotice -match 'still reported locked') 'Bound verification retries when PDC was already clear'
    "$script:checks checks passed"
} finally {
    if ($state.LogPool) { $state.LogPool.Dispose() }
    if ($ui.Form) { $ui.Form.Dispose() }
    if ([IO.File]::Exists($state.Audit)) { [IO.File]::Delete($state.Audit) }
}

