# Looks for one file or process on a Windows host. Reads only. $args: what (name, path or sha256), value, folders.
$ErrorActionPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'
$what = $args[0]; $value = $args[1]; $dirs = if ($args[2]) { $args[2] -split ';' } else { 'C:\Users', 'C:\ProgramData', 'C:\Windows\Temp', 'C:\Temp' }
function Row { "FSR`t" + (($args | ForEach-Object { $v = ([string]$_) -replace "[`t`r`n]+", ' '; if ($v.Length -gt 600) { $v.Substring(0, 600) } else { $v } }) -join "`t") }
function Show($f) { Row file $f.FullName $f.Length $f.LastWriteTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') (Get-Acl $f.FullName).Owner (Get-FileHash $f.FullName).Hash.ToLower() }
switch ($what) {
  'path' { $f = Get-Item -LiteralPath $value -Force; if ($f -and -not $f.PSIsContainer) { Show $f } }
  'name' { Get-ChildItem $dirs -Recurse -File -Force -Filter $value | Select-Object -First 50 | ForEach-Object { Show $_ } }
  'sha256' { Get-ChildItem $dirs -Recurse -File -Force -Include *.exe, *.dll, *.ps1, *.bat, *.vbs, *.js, *.hta, *.scr, *.sys, *.zip, *.doc*, *.xls* | Where-Object Length -lt 50MB |
      Where-Object { (Get-FileHash $_.FullName).Hash -eq $value } | Select-Object -First 50 | ForEach-Object { Show $_ } }
}
$sums = @{}
Get-CimInstance Win32_Process | Where-Object ExecutablePath | ForEach-Object {
  $e = $_.ExecutablePath
  $hit = switch ($what) { 'path' { $e -eq $value } 'name' { $_.Name -like $value } 'sha256' { if (-not $sums[$e]) { $sums[$e] = (Get-FileHash $e).Hash }; $sums[$e] -eq $value } }
  if ($hit) { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; Row process $_.ProcessId "$($o.Domain)\$($o.User)" $e $_.CommandLine }
}
Row end
