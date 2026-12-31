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
