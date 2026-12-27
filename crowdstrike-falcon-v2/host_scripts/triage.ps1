# What a responder looks at first on a Windows host. Reads only. $args[0]: days back for changed files.
$ErrorActionPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'
$days = if ($args[0]) { [int]$args[0] } else { 3 }; $since = (Get-Date).AddDays(-$days)
function Row { "FSR`t" + (($args | ForEach-Object { $v = ([string]$_) -replace "[`t`r`n]+", ' '; if ($v.Length -gt 600) { $v.Substring(0, 600) } else { $v } }) -join "`t") }
function Stamp($t) { if ($t) { $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
$os = Get-CimInstance Win32_OperatingSystem
Row host $os.Caption $os.Version (Stamp $os.LastBootUpTime) (Stamp (Get-Date))
$procs = @{}
Get-CimInstance Win32_Process | ForEach-Object {
  $procs[[int]$_.ProcessId] = $_.Name; $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
  Row process $_.ProcessId $_.ParentProcessId $(if ($o.User) { "$($o.Domain)\$($o.User)" }) (Stamp $_.CreationDate) $_.Name $_.CommandLine $_.ExecutablePath
}
Get-NetTCPConnection | Where-Object { $_.State -in 'Established', 'Listen', 'SynSent' } | ForEach-Object {
  Row connection tcp $_.State "$($_.LocalAddress):$($_.LocalPort)" "$($_.RemoteAddress):$($_.RemotePort)" $_.OwningProcess $procs[[int]$_.OwningProcess] }
(quser 2>$null) | Select-Object -Skip 1 | ForEach-Object { $p = ($_ -replace '^[ >]', '') -split '\s{2,}'; Row session $p[0] $p[1] $p[-1] '' }
Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4624; StartTime = $since } -MaxEvents 400 | Where-Object { $_.Properties[8].Value -in 2, 10 } | Select-Object -First 15 | ForEach-Object {
  Row login "$($_.Properties[6].Value)\$($_.Properties[5].Value)" "type $($_.Properties[8].Value)" (Stamp $_.TimeCreated) $_.Properties[18].Value }
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $a = $_.Actions | Select-Object -First 1; Row persistence task ($_.TaskPath + $_.TaskName) "$($a.Execute) $($a.Arguments)" $_.State $_.Date }
$keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
$keys += Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" }
foreach ($k in $keys) { $i = Get-Item $k; if ($i) { foreach ($n in $i.Property) { Row persistence run_key $n $i.GetValue($n) $k '' } } }
Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -notmatch '(?i)\\windows\\(system32|syswow64|servicing|microsoft\.net)\\' } | ForEach-Object { Row persistence service $_.Name $_.PathName $_.StartName '' }
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
  Row persistence startup $_.Name $_.FullName $_.DirectoryName (Stamp $_.LastWriteTime) }
$n = 0
Get-ChildItem 'C:\Users\*\AppData\Local\Temp', 'C:\Users\*\AppData\Roaming', 'C:\Users\*\Downloads', 'C:\Users\Public', 'C:\Windows\Temp', 'C:\ProgramData' -Recurse -File -Force -Include *.exe, *.dll, *.ps1, *.bat, *.vbs, *.js, *.hta, *.scr, *.lnk, *.docm, *.xlsm |
  Where-Object { $_.LastWriteTime -gt $since -and $_.Length -lt 50MB } | Select-Object -First 40 | ForEach-Object {
  Row file $_.FullName $_.Length (Stamp $_.LastWriteTime) (Get-Acl $_.FullName).Owner (Get-FileHash $_.FullName).Hash.ToLower() }
Row end
