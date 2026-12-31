param([string]$PreviewFolder)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart
[Windows.Forms.Application]::EnableVisualStyles()
$script:checks=0
function Assert-Pref($Condition,$Description) {
    if (!$Condition) { throw "Failed - $Description" }
    $script:checks++
    "OK   $Description"
}
$state.Credential=[pscustomobject]@{UserName='DEMO\tester'}
$state.Pdc='dc01.demo.test'
$state.Controllers=@($state.Pdc)
$state.Domain='demo.test'
$state.Settings=Join-Path $env:TEMP ("LockoutSentinel-{0}.json" -f [guid]::NewGuid())
$script:startupFolder=$state.Settings+'.startup'
$state.Units=@(
    [pscustomobject]@{DN='OU=Finance,DC=demo,DC=test';Path='demo.test/Finance'}
    [pscustomobject]@{DN='OU=East,OU=Finance,DC=demo,DC=test';Path='demo.test/Finance/East'}
    [pscustomobject]@{DN='OU=Support,DC=demo,DC=test';Path='demo.test/Support'}
)
$script:people=@(foreach ($i in 0..2) {
    [pscustomobject]@{ SID="S-1-5-21-123-456-789-100$i"; SamAccountName="user$i"
        DistinguishedName="CN=User\, Demo,$($state.Units[$i].DN)"; LockedOut=$true }
})
function Search-ADAccount { $script:people }
function Get-ADUser {
    param($Identity)
    if ($Identity) { $script:people | Where-Object SID -eq $Identity } else { $script:people }
}
function Get-ADDomain { [pscustomobject]@{ ReplicaDirectoryServers=@($state.Pdc) } }
function Read-SecurityEvents {
    param($Computer,$Id)
    if ($Id -eq 4740) {
        foreach ($person in $script:people) {
            [pscustomobject]@{Time=Get-Date;Computer=$Computer;Key=$person.SID;Fields=@{TargetUserName=$person.SamAccountName; TargetSid=$person.SID; TargetDomainName='PC01'}}
        }
    }
}
$script:sent=@()
function Send-WindowsAlert($Title,$Body,$Sound) {
    $script:sent+=@{Title=$Title;Body=$Body;Sound=$Sound}
    return $true
}
try {
    Set-Configuration ([pscustomobject]@{NpsServers=@('nps.demo.test');IgnoredUsers=@('ignore');RepeatMinutes=21})
    Assert-Pref ($state.Window -eq 21 -and $state.Servers.Count -eq 1 -and $state.Options.Interval -eq 60 -and !$state.Options.OUs.Count) 'Legacy settings retain lists and domain-wide defaults'
    New-Dashboard
    $dialog=New-SettingsDialog
    $p=$ui.Prefs
    Assert-Pref ($p.Hours.Value -eq 48 -and $p.Hours.Maximum -eq 48) 'Default to the full 48-hour event window'
    Assert-Pref ($p.List.Items.Count -eq 3 -and $p.All.Checked) 'Populate OU picker'
    Assert-Pref ($p.StartView.Text -eq 'AD locks') 'Default startup view is selected'
    Assert-Pref ($p.Startup.Enabled -and $p.Startup.SelectedItem -eq 'Do not start') 'Windows startup defaults to off'
    $canvas=[Windows.Forms.Panel]::new()
    $canvas.Size=$dialog.ClientSize; $canvas.BackColor=$dialog.BackColor
    foreach ($ctrl in @($dialog.Controls)) { $canvas.Controls.Add($ctrl) }
    $canvas.CreateControl()
    $canvas.PerformLayout()
    $p.Tabs.SelectedIndex=1
    $p.List.Items[0].Checked=$true
    Assert-Pref (!$p.All.Checked -and $p.Chosen.Count -eq 1) 'Checking an OU switches to selected scope'
    $p.Filter.Text='Support'
    Assert-Pref ($p.List.Items.Count -eq 1 -and $p.Chosen.Count -eq 1) 'Filtering preserves selection'
    $p.List.Items[0].Checked=$true
    $p.Filter.Clear()
    Assert-Pref ($p.List.CheckedItems.Count -eq 2 -and $p.Chosen.Count -eq 2) 'Select multiple OUs across searches'
    $p.List.Items[2].Checked=$false
    if ($PreviewFolder) {
        foreach ($n in 0..3) {
            $p.Tabs.SelectedIndex=$n
            [Windows.Forms.Application]::DoEvents()
            $bmp=[Drawing.Bitmap]::new($canvas.Width,$canvas.Height)
            $canvas.DrawToBitmap($bmp,$canvas.ClientRectangle)
            # DrawToBitmap omits the selected text in native drop-down controls.
            if ($n -eq 0) {
                $graphics=[Drawing.Graphics]::FromImage($bmp)
                try {
                    foreach ($combo in @($p.StartView,$p.Startup)) {
                        $pos=$canvas.PointToClient($combo.PointToScreen([Drawing.Point]::Empty))
                        $rect=[Drawing.Rectangle]::new(($pos.X+2),$pos.Y,($combo.Width-25),$combo.Height)
                        $graphics.FillRectangle([Drawing.Brushes]::White,($rect.X+1),($rect.Y+2),($rect.Width-1),($rect.Height-4))
                        $graphics.DrawString($combo.Text,$combo.Font,[Drawing.Brushes]::Black,($rect.X+2),($rect.Y+3))
                    }
                } finally { $graphics.Dispose() }
            }
            $bmp.Save((Join-Path $PreviewFolder "settings-$n.png"),[Drawing.Imaging.ImageFormat]::Png)
            $bmp.Dispose()
        }
    }
    $p.Interval.Value=45; $p.Hours.Value=6; $p.Sound.Checked=$false; $p.StartView.SelectedIndex=1
    $p.Startup.SelectedIndex=2
    Assert-Pref $p.MinimizeToTray.Checked 'Tray launch defaults to minimizing to the tray'
    $p.Startup.SelectedIndex=1
    Assert-Pref (!$p.MinimizeToTray.Checked) 'Taskbar launch keeps the taskbar button when minimized'
    Assert-Pref ((Get-StartupMode) -eq 'Off') 'Changing the dropdown without saving leaves startup alone'
    $script:worker={ throw 'An old scan cannot replace new settings' }
    Start-Work Scan (New-Request Scan)
    Save-Preferences
    [void]$state.Jobs.Scan.Handle.AsyncWaitHandle.WaitOne(5000)
    Complete-Work Scan
    Assert-Pref (!$state.ScanError -and !$state.Events.Count -and $state.NextScan -le (Get-Date)) 'Discard old in-flight results after saving new scope'
    Assert-Pref ([IO.File]::Exists($state.Settings) -and !$p.Error.Text) "Save configuration $($p.Error.Text)"
    Assert-Pref ((Get-StartupMode) -eq 'Taskbar') 'Save a taskbar shortcut in an isolated folder'
    $shell=New-Object -ComObject WScript.Shell
    $link=$shell.CreateShortcut((Get-StartupLinkPath))
    Assert-Pref ($link.Arguments.Contains('"' + $script:sourceFile + '" -LaunchMode Taskbar') -and $link.TargetPath -like '*\powershell.exe') 'Quote source paths with spaces and pass the taskbar mode'
    Set-StartupMode Tray
    Assert-Pref ((Get-StartupMode) -eq 'Tray' -and [IO.Directory]::GetFiles($script:startupFolder).Length -eq 1) 'Switch to tray mode without creating a duplicate'
    Set-StartupMode Off
    Assert-Pref (![IO.File]::Exists((Get-StartupLinkPath))) 'Turning startup off removes the managed shortcut'
    $link.Description='Another application'
    $link.Save()
    $blocked=$false
    try { Set-StartupMode Off } catch { $blocked=$true }
    Assert-Pref ($blocked -and [IO.File]::Exists((Get-StartupLinkPath))) 'Leave unrelated shortcuts untouched'
    $cfg=Get-Content -LiteralPath $state.Settings -Raw | ConvertFrom-Json
    Set-Configuration $cfg
    Assert-Pref ($state.Options.OUs.Count -eq 1 -and $state.Options.Hours -eq 6 -and $state.Options.Interval -eq 45 -and !$state.Options.Sound -and $state.Options.StartView -eq 'Records') 'Round trip OU and monitoring preferences'
    $req=New-Request Live
    $live=Get-LockedUsers $req
    Assert-Pref ($live.Accounts.Count -eq 2) 'Nested OU contains child users in live results'
    $snap=Get-MonitorSnapshot $req
    Assert-Pref (@(Get-LockoutSummary $snap.Events).Count -eq 2) 'Last lockouts honors OU scope'
    Assert-Pref ($snap.Events.Count -eq 2 -and $snap.Events.Account -notcontains 'user2') 'Security events restricted to resolved in-scope SIDs'
    $req.Children=$false
    Assert-Pref ((Get-LockedUsers $req).Accounts.Count -eq 1 -and (Get-MonitorSnapshot $req).Events.Count -eq 1) 'Direct OU matching handles escaped commas'
    Assert-Pref (!(Test-AccountScope 'CN=Fake\,OU=Finance,DC=demo,DC=test' $req)) 'Escaped commas cannot create a false OU match'
    $blocked=$false
    try { [void](Get-AccountState $people[2].SID $req) } catch { $blocked=$_.Exception.Message -like '*outside*' }
    Assert-Pref $blocked 'PDC identity check rejects out-of-scope actions'
    $p.Chosen.Clear(); $p.All.Checked=$false
    $blocked=$false
    try { [void](Get-PreferenceValues) } catch { $blocked=$true }
    Assert-Pref $blocked 'Blank selection cannot widen monitoring'
    [xml]$xml=New-ToastXml 'A < B' 'Me & you' $false
    Assert-Pref ($xml.toast.audio.silent -eq 'true' -and $xml.toast.visual.binding.text[1] -eq 'Me & you') 'Toast XML escapes names and respects silent mode'
    Reset-AlertHistory
    Update-LiveAlerts $live
    Set-Snapshot $snap
    Assert-Pref (!$sent.Count) 'Initial scans stay silent'
    Update-LiveAlerts @{ Accounts=@() }
    Update-LiveAlerts $live
    $state.Events=@()
    Set-Snapshot $snap
    Assert-Pref ($sent.Count -eq 1 -and $sent[0].Body -notmatch 'user0' -and !$sent[0].Sound) 'Combine repeat alerts and hide names by default'
    $state.Options.Names=$true
    foreach ($key in @($state.Alerted.Keys)) { $state.Alerted[$key]=(Get-Date).AddMinutes(-10) }
    Send-LockAlerts $live.Accounts
    Assert-Pref ($sent.Count -eq 2 -and $sent[1].Body -match 'user0') 'Cooldown expiry and opt-in account names'
    $state.Options.Notify=$false
    $state.Alerted=@{}
    Send-LockAlerts $live.Accounts
    Assert-Pref ($sent.Count -eq 2) 'Disable all notifications'
    $state.Options.Notify=$true; $state.Options.HealthAlerts=$true
    $state.Health=@(New-HealthRow DC $state.Pdc Failed 'Offline')
    Update-HealthAlerts; Update-HealthAlerts
    $state.Health=@()
    Update-HealthAlerts
    Assert-Pref ($sent.Count -eq 4 -and $sent[3].Title -eq 'Monitoring restored') 'Health changes alert once and announce recovery'
    $state.Options.HealthAlerts=$false
    $script:worker={
        switch ($request.Mode) {
            Units { [pscustomobject]@{DN='OU=Finance,DC=demo,DC=test';Path='demo.test/Finance'} }
            Scan { [pscustomobject]@{ Events=@(); Health=@(); Cache=@{}; Time=Get-Date; Controllers=$request.Controllers } }
            Live { [pscustomobject]@{ Accounts=@(); Health=@(); Time=Get-Date; Coverage=1 } }
        }
    }
    Start-UnitLookup
    $state.NextScan=Get-Date
    Invoke-Tick
    $end=(Get-Date).AddSeconds(10)
    while ($state.Jobs.Count -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 50; Invoke-Tick }
    Assert-Pref ($p.List.Items.Count -eq 1 -and $state.LastLive -and $state.LastScan -and !$state.Jobs.Count) 'Load OUs asynchronously while monitoring continues'
    "$script:checks preference checks passed"
} finally {
    if ($canvas) { $canvas.Dispose() }
    if ($dialog) { $dialog.Dispose() }
    if ($ui.Form) { $ui.Form.Dispose() }
    if ([IO.Directory]::Exists($script:startupFolder)) {
        [IO.File]::Delete((Get-StartupLinkPath))
        [IO.Directory]::Delete($script:startupFolder)
    }
    if ([IO.File]::Exists($state.Settings)) { [IO.File]::Delete($state.Settings) }
}
