#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Массовое развёртывание SNMP-телеметрии на компьютерах домена (Windows + Linux).

.DESCRIPTION
    1. Читает конфиг и список целей из AD (OU, фильтр по давности входа, исключения).
    2. Windows -> Invoke-Command (WinRM/Kerberos), пакетно с ThrottleLimit.
    3. Linux    -> scp + ssh (или Ansible, см. §8). Скрипт нормализуется в LF!
    4. Формирует отчёт CSV + Markdown, список недоступных хостов для повторного прогона.

.EXAMPLE
    # Пилот на 3 ПК
    .\Deploy-SnmpTelemetry.ps1 -ComputerName PC-01,PC-02,PC-03 -Verbose

.EXAMPLE
    # Весь OU, только аудит (ничего не меняем)
    .\Deploy-SnmpTelemetry.ps1 -CheckOnly

.EXAMPLE
    # Откат по всему OU
    .\Deploy-SnmpTelemetry.ps1 -Action Uninstall
#>
[CmdletBinding()]
param(
    [string]$ConfigPath  = '.\config\snmp-config.json',
    [string]$PayloadPath = '.\windows\Enable-SnmpAgent.Windows.ps1',
    [string]$LinuxScript = '.\linux\enable-snmp-agent.linux.sh',
    [ValidateSet('Both','Windows','Linux')][string]$Target = 'Both',
    [string[]]$ComputerName,                       # точечный запуск (пилот)
    [ValidateSet('Install','Uninstall')][string]$Action = 'Install',
    [switch]$CheckOnly,
    [string]$LinuxSshUser = 'ansible',             # доменная учётка с sudo на Linux
    [switch]$SkipConnectivityTest
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$cfgRaw  = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
$cfg     = $cfgRaw | ConvertFrom-Json
$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$repDir  = $cfg.Deployment.ReportPath
$null    = New-Item -ItemType Directory -Path $repDir -Force
$results = New-Object System.Collections.Generic.List[object]
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)   # для Linux-файлов: без BOM и с LF

#region ---------- 1. Цели из AD ----------
$props = @('OperatingSystem','DNSHostName','LastLogonDate','Enabled')
if ($ComputerName) {
    $adObjects = foreach ($n in $ComputerName) { Get-ADComputer -Identity $n -Properties $props }
} else {
    $p = @{ Filter = 'Enabled -eq $true'; Properties = $props; SearchScope = 'Subtree' }
    if ($cfg.Deployment.TargetOU) { $p.SearchBase = $cfg.Deployment.TargetOU }
    $adObjects = Get-ADComputer @p
}

$cutoff  = (Get-Date).AddDays(-[int]$cfg.Deployment.MaxLastLogonDays)
$exclude = @($cfg.Deployment.ExcludeComputers)
$targets = @($adObjects | Where-Object {
    ($null -eq $_.LastLogonDate -or $_.LastLogonDate -ge $cutoff) -and ($exclude -notcontains $_.Name)
})

# Windows 10/11: operatingSystem содержит "Windows 10"/"Windows 11".
$winTargets = @($targets | Where-Object { $_.OperatingSystem -like '*Windows 1*' })

# Linux: атрибут operatingSystem у sssd/realmd-объектов часто пуст -> лучше CSV.
$linTargets = @()
$csv = $cfg.Deployment.LinuxComputersCsv
if ($csv -and (Test-Path $csv)) {
    $linTargets = @(Import-Csv $csv)     # ожидается колонка DNSHostName (и опц. Name)
} else {
    $linTargets = @($targets | Where-Object { $_.OperatingSystem -and $_.OperatingSystem -notlike '*Windows*' })
    Write-Warning 'Список Linux взят из AD по operatingSystem. Проверьте его: у AD-joined Linux атрибут часто пустой.'
}
Write-Host "Целей: Windows=$($winTargets.Count) Linux=$($linTargets.Count)" -ForegroundColor Cyan
#endregion

#region ---------- 2. Windows через WinRM ----------
if ($Target -in @('Both','Windows') -and $winTargets.Count) {
    $online = @(); 
    foreach ($c in $winTargets) {
        $fqdn = if ($c.DNSHostName) { $c.DNSHostName } else { $c.Name }
        if ($SkipConnectivityTest -or (Test-WSMan -ComputerName $fqdn -ErrorAction SilentlyContinue)) {
            $online += $fqdn
        } else {
            $results.Add([pscustomobject]@{ Computer=$fqdn; Platform='Windows'; Status='OFFLINE'
                                            ServiceState=''; Listening161=$false; Notes='WinRM недоступен'; Changed=$false })
        }
    }
    if ($online.Count) {
        Write-Host "WinRM-целей доступно: $($online.Count). Запуск (ThrottleLimit=$($cfg.Deployment.ThrottleLimit))..."
        # Позиционные аргументы payload: ConfigJson, Action, CheckOnly.
        # JSON передаём строкой -> клиенту не нужен доступ к шаре (нет double-hop).
        $icm = @{
            ComputerName  = $online
            FilePath      = $PayloadPath
            ArgumentList  = @($cfgRaw, $Action, [bool]$CheckOnly)
            ThrottleLimit = [int]$cfg.Deployment.ThrottleLimit
            ErrorAction   = 'SilentlyContinue'
            ErrorVariable = 'remErr'
        }
        Invoke-Command @icm | ForEach-Object {
            $_ | Add-Member -NotePropertyName Platform -NotePropertyValue 'Windows' -Force
            $results.Add($_)
        }
        foreach ($e in $remErr) {
            $name = if ($e.TargetObject) { [string]$e.TargetObject } else { 'unknown' }
            $results.Add([pscustomobject]@{ Computer=$name; Platform='Windows'; Status='ERROR'
                                            Notes=$e.Exception.Message; Changed=$false })
        }
    }
}
#endregion

#region ---------- 3. Linux через SSH (для небольшого парка; для масштабa — Ansible §8) ----------
if ($Target -in @('Both','Linux') -and $linTargets.Count) {
    # 3.1 Готовим env-файл конфигурации (LF, без BOM) — секреты не пойдут в командную строку.
    $s = $cfg.Snmp; $l = $cfg.Linux
    $envLines = @(
        "SNMP_MODE=$($s.Mode)"
        "SNMP_COMMUNITY='$($s.Community)'"
        "SNMP_MANAGERS='$($s.AllowedManagers -join ',')'"
        "SNMP_TRAP_RECEIVERS='$($s.TrapReceivers -join ',')'"
        "SNMP_TRAP_COMMUNITY='$($s.TrapCommunity)'"
        "SNMP_AUTH_TRAPS=$([int][bool]$s.EnableAuthTraps)"
        "SNMP_TRAPS_MONITORS=$([int][bool]$l.TrapMonitors)"
        "SNMP_SYS_CONTACT='$($s.SysContact)'"
        "SNMP_SYS_LOCATION='$($s.SysLocation)'"
        "SNMP_LISTEN='$($l.ListenAddresses -join ',')'"
        "SNMP_EXTENDED=$([int][bool]$l.ExtendedMetrics)"
        "SNMP_MANAGE_FIREWALL=$([int][bool]$l.ManageFirewall)"
        "SNMP_V3_USER='$($s.V3.User)'"
        "SNMP_V3_AUTH_PROTO='$($s.V3.AuthProtocol)'"
        "SNMP_V3_AUTH_PASS='$($s.V3.AuthPassword)'"
        "SNMP_V3_PRIV_PROTO='$($s.V3.PrivProtocol)'"
        "SNMP_V3_PRIV_PASS='$($s.V3.PrivPassword)'"
    )
    $tmpEnv = Join-Path $env:TEMP "snmp-$stamp.env"
    [IO.File]::WriteAllText($tmpEnv, ($envLines -join "`n") + "`n", $utf8NoBom)

    # 3.2 Нормализуем .sh в LF (иначе на Linux будет "/bin/bash^M: bad interpreter").
    $tmpSh = Join-Path $env:TEMP "enable-snmp-$stamp.sh"
    [IO.File]::WriteAllText($tmpSh, ((Get-Content -LiteralPath $LinuxScript -Raw) -replace "`r`n", "`n"), $utf8NoBom)

    $sudo = if ($LinuxSshUser -eq 'root') { '' } else { 'sudo ' }
    foreach ($h in $linTargets) {
        $fqdn = if ($h.DNSHostName) { $h.DNSHostName } else { $h.Name }
        Write-Verbose "Linux: $fqdn"
        & scp -q -o BatchMode=yes -o StrictHostKeyChecking=accept-new $tmpEnv "${LinuxSshUser}@${fqdn}:/tmp/snmp-telemetry.env" 2>$null
        & scp -q -o BatchMode=yes -o StrictHostKeyChecking=accept-new $tmpSh  "${LinuxSshUser}@${fqdn}:/tmp/enable-snmp-agent.sh" 2>$null
        $flag = if ($Action -eq 'Uninstall') { '--uninstall' } elseif ($CheckOnly) { '--check-only' } else { '' }
        $cmd  = "chmod 600 /tmp/snmp-telemetry.env; ${sudo}bash /tmp/enable-snmp-agent.sh --config /tmp/snmp-telemetry.env $flag; rc=`$?; " +
                "shred -u /tmp/snmp-telemetry.env 2>/dev/null || rm -f /tmp/snmp-telemetry.env; rm -f /tmp/enable-snmp-agent.sh; exit `$rc"
        $out  = & ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "${LinuxSshUser}@${fqdn}" $cmd 2>&1
        $rc   = $LASTEXITCODE
        $status = switch ($rc) { 0 {'OK'} 1 {'WARN'} 2 {'ERROR'} default {'UNREACHABLE'} }
        $results.Add([pscustomobject]@{
            Computer=$fqdn; Platform='Linux'; Status=$status; Changed=($out -match 'changed=1')
            ServiceState=''; Listening161=$null; Notes=(($out | Select-Object -Last 3) -join ' / ')
        })
    }
    Remove-Item $tmpEnv, $tmpSh -Force -ErrorAction SilentlyContinue
}
#endregion

#region ---------- 4. Отчёты ----------
$csvPath = Join-Path $repDir "snmp-deploy-$stamp.csv"
$results | Select-Object Computer,Platform,Status,Changed,ServiceState,Listening161,RebootRequired,Notes,Log |
           Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$md = @("# Отчёт развёртывания SNMP — $(Get-Date -Format 'yyyy-MM-dd HH:mm')", '',
        "Действие: **$Action**, CheckOnly: **$([bool]$CheckOnly)**", '',
        '| Статус | Количество |', '|---|---|')
$results | Group-Object Status | Sort-Object Count -Descending | ForEach-Object { $md += "| $($_.Name) | $($_.Count) |" }
$md += @('', '| Компьютер | Платформа | Статус | Изменён | Служба | UDP161 | Заметки |', '|---|---|---|---|---|---|---|')
foreach ($r in $results) {
    $md += "| $($r.Computer) | $($r.Platform) | $($r.Status) | $($r.Changed) | $($r.ServiceState) | $($r.Listening161) | $($r.Notes) |"
}
$mdPath = Join-Path $repDir "snmp-deploy-$stamp.md"
$md | Set-Content -LiteralPath $mdPath -Encoding UTF8

Write-Host "`nГотово. CSV: $csvPath`nMD : $mdPath" -ForegroundColor Green
$results | Group-Object Status | Format-Table Name, Count -AutoSize

# Хосты для повторного прогона (недоступные/ошибки) — удобно скормить в -ComputerName.
($results | Where-Object { $_.Status -in @('OFFLINE','UNREACHABLE','ERROR') }).Computer |
    Set-Content (Join-Path $repDir "retry-$stamp.txt") -Encoding UTF8
#endregion
