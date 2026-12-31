$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart
[Windows.Forms.Application]::EnableVisualStyles()
function Start-SignIn($Candidate,$Save){$script:login=$true}
function Show-CredentialDialog { $script:prompt=$true }
foreach($mode in @('Normal','Taskbar','Tray','Missing')){
    $script:prompt=$false;$script:login=$false
    $script:ui=@{Form=[Windows.Forms.Form]::new()}
    $ui.Form.Text='Lockout Sentinel startup test'
    $ui.Form.StartPosition='Manual'; $ui.Form.Location=[Drawing.Point]::new(-5000,-5000)
    $state.Options.MinimizeToTray=$true
    if($mode -eq 'Missing'){Initialize-WindowMode 'Tray'}else{Initialize-WindowMode $mode}
    $ui.Form.add_Shown({
        if($mode -eq 'Missing') {Start-InitialSignIn $null}
        else{Start-InitialSignIn @('DEMO\tester','test')}
    })
    try{
        $ui.Form.Show()
        [Windows.Forms.Application]::DoEvents()
        $visible=$ui.Form.Visible; $window=$ui.Form.WindowState
        "$mode window=$window visible=$visible taskbar=$($ui.Form.ShowInTaskbar) login=$script:login prompt=$script:prompt"
        switch($mode){
          'Normal' {if (!$visible -or $window -ne 'Normal' -or !$script:login){throw 'Normal launch failed'}}
          'Taskbar' {if (!$visible -or $window -ne 'Minimized' -or !$ui.Form.ShowInTaskbar -or !$script:login){throw 'Taskbar failed'}}
          'Tray' {if ($visible -or !$script:login){throw 'Tray failed'}}
          'Missing' {if (!$visible -or $window -ne 'Normal' -or !$script:prompt){throw 'Missing login failed'}}
        }
        Show-Dashboard
        [Windows.Forms.Application]::DoEvents()
        if(!$ui.Form.Visible -or $ui.Form.WindowState -ne 'Normal'){throw 'Restore failed'}
        $ui.Form.WindowState='Minimized'
        [Windows.Forms.Application]::DoEvents()
        if($ui.Form.Visible){throw 'Manual minimize did not honor settings'}
    }finally{$ui.Form.Dispose()}
}
'4 startup modes passed'

$state.Settings=Join-Path $env:TEMP ("LockoutSentinel-tour-"+[guid]::NewGuid()+".json")
try {
    New-Dashboard
    $ui.Form.Show()
    Show-DashboardTour
    if ($ui.Tour.Back.Enabled -or $ui.Tour.Index -ne 0) { throw 'Tour should begin on its first step' }
    $ui.Tour.Next.PerformClick()
    $ui.Tour.Back.PerformClick()
    if ($ui.Tour.Index -ne 0) { throw 'Back should return to the previous step' }
    for ($i=0;$i -lt $ui.Tour.Steps.Count;$i++) {
        if ($ui.Tour.Index -ne $i -or !$ui.Form.ClientRectangle.Contains($ui.Tour.Card.Bounds)) { throw 'Tour navigation or positioning failed' }
        $ui.Tour.Next.PerformClick()
        if (!$ui.Tour) { break }
    }
    $saved=Get-Content -Raw -LiteralPath $state.Settings | ConvertFrom-Json
    if ($ui.Tour -or !$saved.TourSeen) { throw 'Finish should dismiss and remember the walkthrough' }
    $state.TourSeen=$false
    Set-Configuration $saved
    if (!$state.TourSeen) { throw 'Next launch should remember the tour' }
    $ui.TourButton.PerformClick()
    if (!$ui.Tour -or $ui.Tour.Index -ne 0) { throw 'Replay should start at the beginning' }
    ($ui.Tour.Card.Controls | Where-Object Text -eq 'Skip tour').PerformClick()
    if ($ui.Tour) { throw 'Skip should dismiss the tour' }
    'Walkthrough navigation, completion, persistence and replay passed'
} finally {
    $ui.Form.Dispose()
    [IO.File]::Delete($state.Settings)
}

$state.Settings=Join-Path $env:TEMP ("LockoutSentinel-close-"+[guid]::NewGuid()+".json")
$ui.Form=[Windows.Forms.Form]::new()
$ui.Form.Add_FormClosing({param($sender,$eventArgs) Resolve-DashboardClose $eventArgs})
function Show-CloseChoice { $script:prompts++; return $script:choice }
$script:prompts=0
try {
    '{"Interval":120}' | Set-Content -LiteralPath $state.Settings
    $ui.Form.Show()
    $script:choice=@{Mode='Cancel';Remember=$true}
    $ui.Form.Close()
    if (!$ui.Form.Visible -or $state.Options.CloseMode -ne 'Ask') { throw 'Dismiss must leave the window open' }
    $script:choice=@{Mode='Tray';Remember=$false}
    $ui.Form.Close()
    if ($ui.Form.Visible -or $ui.Form.IsDisposed -or $state.Options.CloseMode -ne 'Ask') { throw 'One-time tray choice failed' }
    Show-Dashboard
    $script:choice.Remember=$true
    $ui.Form.Close()
    $saved=Get-Content -Raw -LiteralPath $state.Settings | ConvertFrom-Json
    if ($saved.CloseMode -ne 'Tray' -or $saved.Interval -ne 120) { throw 'Close choice must preserve existing settings' }
    $state.Options.CloseMode='Ask'
    Set-Configuration $saved
    Show-Dashboard
    $ui.Form.Close()
    if ($ui.Form.Visible -or $script:prompts -ne 3) { throw 'Remembered tray choice failed' }
    Close-Dashboard
    if (!$ui.Form.IsDisposed -or $script:prompts -ne 3) { throw 'Explicit exit must close a tray-resident app' }
    $ui.Form=[Windows.Forms.Form]::new()
    $ui.Form.Add_FormClosing({param($sender,$eventArgs) Resolve-DashboardClose $eventArgs})
    $state.Options.CloseMode='Ask'
    $script:choice.Mode='Exit'
    $ui.Form.Show()
    $ui.Form.Close()
    if (!$ui.Form.IsDisposed -or $state.Options.CloseMode -ne 'Exit') { throw 'Remembered exit failed' }
    'Dashboard close choices passed'
} finally {
    $ui.Form.Dispose()
    [IO.File]::Delete($state.Settings)
}
