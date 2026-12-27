# Changes a Windows host. $args: action, target, check. Each step prints what it did, and what it left alone.
$ErrorActionPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'
$action = $args[0]; $target = $args[1]; $check = $args[2]
function Row { "FSR`t" + (($args | ForEach-Object { ([string]$_) -replace "[`t`r`n]+", ' ' }) -join "`t") }
function Pack($text) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$text)) }
function Main {
  switch ($action) {
    'kill' {
      $p = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$target)"
      if (-not $p) { return Row step gone "process $target" 'does not run' }
      if ($check -and $p.Name -ne $check -and $p.ExecutablePath -ne $check) { return Row step refused "process $target" "is $($p.Name), not $check" }
      if ([int]$target -le 4 -or $p.Name -in 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe', 'smss.exe', 'winlogon.exe', 'CSFalconService.exe') { return Row step refused "process $target" 'is protected' }
      Stop-Process -Id $target -Force; Start-Sleep 1
      if (Get-Process -Id $target) { Row step failed "process $target" 'still runs' } else { Row step stopped "process $target" $(if ($p.ExecutablePath) { $p.ExecutablePath } else { $p.Name }) }
    }
    'file' {
      $f = Get-Item -LiteralPath $target -Force
      if (-not $f -or $f.PSIsContainer) { return Row step gone $target 'does not exist' }
      $sum = (Get-FileHash -LiteralPath $f.FullName).Hash.ToLower()
      if ($sum -ne $check) { return Row step refused $target "has another SHA256: $sum" }
      Get-CimInstance Win32_Process | Where-Object ExecutablePath -eq $f.FullName | ForEach-Object { Stop-Process -Id $_.ProcessId -Force; Row step stopped "process $($_.ProcessId)" $f.FullName }
      Start-Sleep 1; Remove-Item -LiteralPath $f.FullName -Force
      if (Test-Path -LiteralPath $target) { Row step failed $target 'is still there' } else { Row step removed $target $sum }
    }
    'task' {
      $t = Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -eq $target }
      if (-not $t) { return Row step refused $target 'is no scheduled task' }
      if ($t.TaskPath -like '\Microsoft\*') { return Row step refused $target 'belongs to Windows' }
      Row backup $target (Pack (Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath)); Stop-ScheduledTask -InputObject $t; Unregister-ScheduledTask -InputObject $t -Confirm:$false
      if (Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -eq $target }) { Row step failed $target 'is still there' } else { Row step removed $target 'scheduled task' }
    }
    'run_key' {
      $k = Get-Item $check
      if ($check -notmatch '\\CurrentVersion\\Run(Once)?$' -or -not $k -or $k.Property -notcontains $target) { return Row step refused $target 'is no entry of that Run key' }
      Row backup "$check\$target" (Pack $k.GetValue($target)); Remove-ItemProperty -LiteralPath $k.PSPath -Name $target -Force
      if ((Get-Item $check).Property -contains $target) { Row step failed $target 'is still there' } else { Row step removed $target $check }
    }
    'service' {
      $s = Get-CimInstance Win32_Service | Where-Object Name -eq $target
      if (-not $s) { return Row step refused $target 'is no service' }
      if ($s.PathName -match '(?i)\\windows\\|CrowdStrike') { return Row step refused $target 'belongs to Windows or the sensor' }
      Row backup $target (Pack ($s | Select-Object Name, DisplayName, PathName, StartMode, StartName | ConvertTo-Json)); Stop-Service $target -Force; Set-Service $target -StartupType Disabled
      if ((Get-Service $target).Status -eq 'Running') { Row step failed $target 'still runs' } else { Row step disabled $target $s.PathName }
    }
    { $_ -in 'disable_user', 'enable_user' } {
      $u = Get-LocalUser -Name $target
      if (-not $u -or $u.SID.Value -like '*-500') { return Row step refused $target 'is no ordinary local user' }
      if ($action -eq 'enable_user') { Enable-LocalUser $target; return Row step unlocked $target '' }
      Disable-LocalUser $target; Row step locked $target 'sign-in'
      (quser $target 2>$null) | Select-Object -Skip 1 | ForEach-Object { if ($_ -match '\s(\d+)\s+(Active|Disc)') { logoff $Matches[1]; Row step stopped $target "session $($Matches[1])" } }
    }
  }
}
Main
Row end
