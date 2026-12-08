#Requires -Version 5.1
<#
.SYNOPSIS
    Установка, активация и настройка SNMP-агента на Windows 10/11 (идемпотентно).

.DESCRIPTION
    Шаги:
      1. Загрузка конфигурации (JSON строкой — для WinRM, либо файл — для GPO).
      2. Проверка контекста (нужен локальный админ / SYSTEM) и версии ОС.
      3. Бэкап ветки реестра HKLM\SYSTEM\CCS\Services\SNMP в .reg (для откатa).
      4. Установка Feature on Demand: SNMP.Client (+ опционально WMI-SNMP-Provider).
      5. Настройка реестра: community (READ ONLY), PermittedManagers, sysContact/
         sysLocation/sysServices, trap-получатели, authentication traps.
      6. Служба SNMP: Automatic + политика восстановления; SNMPTRAP -> Disabled.
      7. Брандмауэр: UDP 161 inbound ТОЛЬКО с IP коллектора; UDP 162 outbound;
         отключение «широких» правил для 161.
      8. Самопроверка: служба запущена, snmp.exe слушает UDP 161. Возврат отчёта.

.PARAMETER ConfigJson
    JSON одной строкой. Передаётся оркестратором: -ArgumentList @($json,'Install',$false).
    Файл не нужен => нет проблемы double-hop при доступе к шаре из удалённой сессии.

.PARAMETER Action
    Install (по умолчанию) | Uninstall (полный откат).

.PARAMETER CheckOnly
    $true = аудит дрейфа: ничего не меняем, только пишем в лог «что было бы сделано».

.PARAMETER ConfigPath
    Путь к JSON (UNC допускается). Используется в GPO Startup Script (SYSTEM имеет
    доступ к SYSVOL/шаре учётной записью компьютера).

.PARAMETER FodSource
    Каталог с payload FoD (например \\srv-file01\FoD$\Win11_24H2). Нужен, если
    Add-WindowsCapability падает с 0x800f0954 / 0x800f0950 (WSUS/запрет WU).

.PARAMETER LimitAccess
    Запретить обращение к Windows Update (использовать только -FodSource).

.EXAMPLE
    .\Enable-SnmpAgent.Windows.ps1 -ConfigPath .\config\snmp-config.json

.EXAMPLE
    .\Enable-SnmpAgent.Windows.ps1 -ConfigPath .\config\snmp-config.json -CheckOnly $true

.EXAMPLE
    .\Enable-SnmpAgent.Windows.ps1 -ConfigPath .\config\snmp-config.json -Action Uninstall

.NOTES
    Коды выхода: 0 = OK, 1 = WARN, 2 = ERROR.
    Лог: C:\ProgramData\SnmpTelemetry\logs\snmp-<timestamp>.log
    ВАЖНО: порядок позиционных параметров (ConfigJson, Action, CheckOnly) значим для
    Invoke-Command -ArgumentList — не меняйте его.
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)][string]$ConfigJson,
    [Parameter(Position=1)][ValidateSet('Install','Uninstall')][string]$Action = 'Install',
    [Parameter(Position=2)][bool]$CheckOnly = $false,
    [string]$ConfigPath,
    [string]$FodSource,
    [switch]$LimitAccess
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # заметно ускоряет удалённые сессии

#region ============ 0. Инфраструктура: лог, отчёт, хелперы ============

$root      = Join-Path $env:ProgramData 'SnmpTelemetry'
$logDir    = Join-Path $root 'logs'
$backupDir = Join-Path $root 'backup'
$null = New-Item -ItemType Directory -Path $logDir, $backupDir -Force
$logFile = Join-Path $logDir ('snmp-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))

$script:Changed = $false          # флаг «конфигурация реально менялась»
$script:Notes   = @()             # WARN/ERROR для итогового отчёта

function Write-Log {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR')][string]$Level = 'INFO')
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
    Write-Verbose $line
    if ($Level -ne 'INFO') { $script:Notes += "${Level}: $Message" }
}

# Безопасное чтение свойства JSON: если поля нет -> значение по умолчанию.
function Get-Cfg {
    param($Object, [string]$Name, $Default)
    if ($null -ne $Object -and ($Object.PSObject.Properties.Name -contains $Name) -and $null -ne $Object.$Name) {
        return $Object.$Name
    }
    return $Default
}

# Идемпотентная запись одного значения реестра.
function Set-RegValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('String','DWord','ExpandString','MultiString')][string]$Type = 'String'
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        $script:Changed = $true
        if ($CheckOnly) { Write-Log "CHECK-ONLY: создал бы ключ $Path" 'WARN'; return }
        $null = New-Item -Path $Path -Force
    }
    $key     = Get-Item -LiteralPath $Path
    $current = $key.GetValue($Name, $null)
    if ($null -eq $current -or [string]$current -ne [string]$Value) {
        $script:Changed = $true
        if ($CheckOnly) {
            Write-Log "CHECK-ONLY: $Path :: $Name = '$Value' (сейчас '$current')" 'WARN'
        } else {
            $null = New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force
            Write-Log "REG  $Path :: $Name = '$Value' [$Type]"
        }
    }
}

# Список строк вида "1"=IP,"2"=IP (PermittedManagers / TrapConfiguration).
# Сравниваем как множества — порядок не важен, лишние значения удаляются.
function Set-RegStringList {
    param([Parameter(Mandatory)][string]$Path, [string[]]$Values)
    $existing = @()
    if (Test-Path -LiteralPath $Path) {
        $k = Get-Item -LiteralPath $Path
        $existing = @($k.GetValueNames() | ForEach-Object { $k.GetValue($_) })
    }
    $desired = @($Values)
    if ((($existing | Sort-Object) -join '|') -eq (($desired | Sort-Object) -join '|')) { return }

    $script:Changed = $true
    if ($CheckOnly) { Write-Log "CHECK-ONLY: $Path := $($desired -join ', ')" 'WARN'; return }
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
    $null = New-Item -Path $Path -Force
    for ($i = 0; $i -lt $desired.Count; $i++) {
        $null = New-ItemProperty -LiteralPath $Path -Name ([string]($i + 1)) `
                                 -Value $desired[$i] -PropertyType String -Force
    }
    Write-Log "REG  $Path := $($desired -join ', ')"
}

# Правило брандмауэра: создаём или приводим к целевому состоянию (без дублей).
function Set-FwRule {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$DisplayName,
        [ValidateSet('Inbound','Outbound')][string]$Direction = 'Inbound',
        [string]$Protocol = 'UDP',
        [int]$LocalPort,
        [int]$RemotePort,
        [string[]]$RemoteAddress = @('Any'),
        [string[]]$Profiles = @('Domain','Private'),
        [string]$Service
    )
    $rule = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if (-not $rule) {
        $script:Changed = $true
        if ($CheckOnly) { Write-Log "CHECK-ONLY: создал бы правило FW '$Name'" 'WARN'; return }
        $new = @{
            Name = $Name; DisplayName = $DisplayName; Direction = $Direction
            Protocol = $Protocol; Action = 'Allow'; Enabled = 'True'; Profile = $Profiles
        }
        if ($LocalPort)  { $new.LocalPort  = $LocalPort }
        if ($RemotePort) { $new.RemotePort = $RemotePort }
        if ($Service)    { $new.Service    = $Service }
        $rule = New-NetFirewallRule @new
        Write-Log "FW   создано правило '$Name'"
    } else {
        Set-NetFirewallRule -Name $Name -DisplayName $DisplayName -Direction $Direction `
                            -Action Allow -Enabled True -Profile $Profiles | Out-Null
    }

    # Фильтр портов и адресов задаётся отдельными cmdlet'ами (Set-NetFirewallRule их не умеет).
    $pf = $rule | Get-NetFirewallPortFilter
    $wantLocal  = if ($LocalPort)  { [string]$LocalPort }  else { 'Any' }
    $wantRemote = if ($RemotePort) { [string]$RemotePort } else { 'Any' }
    if ($pf.Protocol -ne $Protocol -or [string]$pf.LocalPort -ne $wantLocal -or [string]$pf.RemotePort -ne $wantRemote) {
        $script:Changed = $true
        if (-not $CheckOnly) {
            Set-NetFirewallPortFilter -InputObject $pf -Protocol $Protocol `
                                      -LocalPort $wantLocal -RemotePort $wantRemote | Out-Null
        }
    }
    $af = $rule | Get-NetFirewallAddressFilter
    if ((($af.RemoteAddress | Sort-Object) -join '|') -ne ((@($RemoteAddress) | Sort-Object) -join '|')) {
        $script:Changed = $true
        if (-not $CheckOnly) {
            Set-NetFirewallAddressFilter -InputObject $af -RemoteAddress $RemoteAddress | Out-Null
        }
    }
}

$report = [ordered]@{
    Computer = $env:COMPUTERNAME; Action = $Action; CheckOnly = $CheckOnly
    Status = 'ERROR'; Changed = $false; AgentCapability = ''; ServiceState = ''
    StartType = ''; Listening161 = $false; Community = ''; Managers = ''
    RebootRequired = $false; Notes = ''; Log = $logFile
}

#endregion

try {
    #region ============ 1. Конфигурация ============
    if     ($ConfigJson) { $cfg = $ConfigJson | ConvertFrom-Json }
    elseif ($ConfigPath) { $cfg = (Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8) | ConvertFrom-Json }
    else   { throw 'Конфигурация не передана: укажите -ConfigJson или -ConfigPath.' }

    $s = $cfg.Snmp
    $w = if ($cfg.PSObject.Properties.Name -contains 'Windows') { $cfg.Windows } else { $null }

    $community   = [string](Get-Cfg $s 'Community' '')
    $managers    = @(Get-Cfg $s 'AllowedManagers' @())
    $trapRcvs    = @(Get-Cfg $s 'TrapReceivers' @())
    $trapComm    = [string](Get-Cfg $s 'TrapCommunity' $community)
    $authTraps   = [int]([bool](Get-Cfg $s 'EnableAuthTraps' $false))
    $contact     = [string](Get-Cfg $s 'SysContact' '')
    $location    = [string](Get-Cfg $s 'SysLocation' '')
    $sysServices = [int]   (Get-Cfg $s 'SysServices' 76)
    $purgeComm   = [bool]  (Get-Cfg $s 'RemoveOtherCommunities' $true)
    $wmiProvider = [bool]  (Get-Cfg $w 'InstallWmiSnmpProvider' $false)
    $killBad     = [bool]  (Get-Cfg $w 'DisableInsecureSnmpRules' $true)
    $profiles    = @(Get-Cfg $w 'FirewallProfiles' @('Domain','Private'))
    $noTrapSvc   = [bool]  (Get-Cfg $w 'DisableSnmpTrapService' $true)
    if (-not $FodSource) { $FodSource = [string](Get-Cfg $w 'FodSource' '') }
    if (-not $LimitAccess -and [bool](Get-Cfg $w 'LimitAccess' $false)) { $LimitAccess = $true }

    # Валидация: без этого агент либо небезопасен, либо бесполезен.
    if ($managers.Count -eq 0) { throw 'Snmp.AllowedManagers пуст: открывать 161 всем запрещено политикой скрипта.' }
    if ($Action -eq 'Install') {
        if ($community.Length -lt 12)              { throw 'Community должен быть не короче 12 символов.' }
        if ($community -in @('public','private'))  { throw 'Community public/private запрещены.' }
    }
    if ([int](Get-Cfg $s 'PollingPort' 161) -ne 161) {
        Write-Log 'Агент Windows всегда слушает UDP 161; кастомный порт игнорируется.' 'WARN'
    }

    # Подстановки в sysLocation: {SITE} -> AD-сайт, {COMPUTER} -> имя хоста.
    $site = 'unknown'
    try {
        $out = & nltest.exe /dsgetsite 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) { $site = ($out | Select-Object -First 1).Trim() }
    } catch { }
    $location = $location -replace '\{SITE\}', $site -replace '\{COMPUTER\}', $env:COMPUTERNAME

    $report.Community = $community
    $report.Managers  = $managers -join ','
    Write-Log "Старт: Action=$Action CheckOnly=$CheckOnly Managers=$($managers -join ',')"
    #endregion

    #region ============ 2. Проверка контекста и ОС ============
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
              [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Нужны права локального администратора. Текущий контекст: $($id.Name)"
    }
    $os = Get-CimInstance Win32_OperatingSystem
    Write-Log "ОС: $($os.Caption) (build $($os.BuildNumber)); контекст: $($id.Name)"
    if ($os.ProductType -ne 1) { Write-Log 'Это не рабочая станция (ProductType != 1) — проверьте область применения.' 'WARN' }
    #endregion

    #region ============ 3. Бэкап реестра ============
    $backupFile = Join-Path $backupDir ('snmp-reg-{0:yyyyMMdd-HHmmss}.reg' -f (Get-Date))
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP') {
        if (-not $CheckOnly) {
            & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\SNMP' $backupFile /y | Out-Null
            Write-Log "Бэкап реестра: $backupFile"
        }
    }
    #endregion

    $snmpKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP'
    $paramsKey  = "$snmpKey\Parameters"
    $fwInName   = 'SNMP-Telemetry-In-UDP161'
    $fwOutName  = 'SNMP-Telemetry-Traps-Out-UDP162'

    #region ============ 4. Ветка ОТКАТА ============
    if ($Action -eq 'Uninstall') {
        Write-Log '=== ОТКАТ: удаление SNMP-агента и его настроек ==='
        foreach ($n in @($fwInName, $fwOutName)) {
            if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) {
                if (-not $CheckOnly) { Remove-NetFirewallRule -Name $n }
                $script:Changed = $true; Write-Log "FW   удалено правило '$n'"
            }
        }
        if (Get-Service SNMP -ErrorAction SilentlyContinue) {
            if (-not $CheckOnly) {
                Stop-Service SNMP -Force -ErrorAction SilentlyContinue
                Set-Service  SNMP -StartupType Disabled
            }
            $script:Changed = $true; Write-Log 'Служба SNMP остановлена и отключена'
        }
        foreach ($sub in @('ValidCommunities','PermittedManagers','TrapConfiguration')) {
            $p = Join-Path $paramsKey $sub
            if (Test-Path $p) {
                if (-not $CheckOnly) { Remove-Item -LiteralPath $p -Recurse -Force }
                $script:Changed = $true; Write-Log "REG  удалён $p"
            }
        }
        foreach ($cap in @('SNMP.Client~~~~0.0.1.0','WMI-SNMP-Provider.Client~~~~0.0.1.0')) {
            $c = Get-WindowsCapability -Online -Name $cap -ErrorAction SilentlyContinue
            if ($c -and $c.State -eq 'Installed') {
                if (-not $CheckOnly) {
                    $r = Remove-WindowsCapability -Online -Name $cap
                    if ($r.RestartNeeded) { $report.RebootRequired = $true }
                }
                $script:Changed = $true; Write-Log "FoD  удалён $cap"
            }
        }
        $report.Status = 'OK'
        return
    }
    #endregion

    #region ============ 5. Установка Feature on Demand ============
    # SNMP в Win10/11 — компонент по требованию. Без него службы SNMP просто нет.
    $capName = 'SNMP.Client~~~~0.0.1.0'
    $cap = Get-WindowsCapability -Online -Name $capName
    $report.AgentCapability = $cap.State
    if ($cap.State -ne 'Installed') {
        $script:Changed = $true
        if ($CheckOnly) {
            Write-Log "CHECK-ONLY: установил бы FoD $capName" 'WARN'
        } else {
            Write-Log "Установка FoD $capName (может занять 30–120 с)..."
            $p = @{ Online = $true; Name = $capName }
            if ($FodSource)   { $p.Source = $FodSource }
            if ($LimitAccess) { $p.LimitAccess = $true }
            try {
                $r = Add-WindowsCapability @p
            } catch {
                throw ("FoD не установился: $($_.Exception.Message). " +
                       'Частые причины: 0x800f0954 — политика WSUS/запрет загрузки с Windows Update; ' +
                       '0x800f0950 — недоступен источник. Решение: -FodSource "\\server\FoD$\Win11" -LimitAccess ' +
                       'либо GPO "Specify settings for optional component installation..." → загрузка напрямую с WU.')
            }
            if ($r.RestartNeeded) { $report.RebootRequired = $true; Write-Log 'FoD требует перезагрузки' 'WARN' }
            $report.AgentCapability = (Get-WindowsCapability -Online -Name $capName).State
            Write-Log "FoD $capName => $($report.AgentCapability)"
        }
    } else { Write-Log "FoD $capName уже установлен" }

    # Опциональный WMI-провайдер: даёт SNMP-доступ к классам Win32_*. Расширяет
    # поверхность атаки — включайте только если коллектор реально это использует.
    if ($wmiProvider) {
        $wmiCap = 'WMI-SNMP-Provider.Client~~~~0.0.1.0'
        if ((Get-WindowsCapability -Online -Name $wmiCap).State -ne 'Installed') {
            if (-not $CheckOnly) {
                $wp = @{ Online = $true; Name = $wmiCap }
                if ($FodSource) { $wp.Source = $FodSource }
                if ($LimitAccess) { $wp.LimitAccess = $true }
                Add-WindowsCapability @wp | Out-Null
            }
            $script:Changed = $true; Write-Log "FoD $wmiCap установлен"
        }
    }
    #endregion

    #region ============ 6. Реестр агента ============
    <#
      Схема настроек SNMP в реестре Windows:
      Parameters
        EnableAuthenticationTraps (DWORD 0/1)  — слать ли authenticationFailure
        ValidCommunities\<community> (DWORD)   — 1=None 2=Notify 4=READ ONLY 8=RW 16=ReadCreate
        PermittedManagers\"1","2".. (SZ)       — IP/имена, кому разрешено опрашивать
        RFC1156Agent\sysContact,sysLocation (SZ), sysServices (DWORD)
        TrapConfiguration\<community>\"1","2".. (SZ) — получатели trap
    #>
    if ($purgeComm -and (Test-Path "$paramsKey\ValidCommunities")) {
        $k = Get-Item "$paramsKey\ValidCommunities"
        foreach ($n in $k.GetValueNames()) {
            if ($n -ne $community) {
                $script:Changed = $true
                if ($CheckOnly) { Write-Log "CHECK-ONLY: удалил бы community '$n'" 'WARN' }
                else { Remove-ItemProperty -LiteralPath $k.PSPath -Name $n -Force; Write-Log "REG  удалён чужой community '$n'" }
            }
        }
    }
    Set-RegValue -Path "$paramsKey\ValidCommunities" -Name $community -Value 4 -Type DWord   # 4 = READ ONLY
    Set-RegStringList -Path "$paramsKey\PermittedManagers" -Values $managers
    Set-RegValue -Path $paramsKey -Name 'EnableAuthenticationTraps' -Value $authTraps -Type DWord
    Set-RegValue -Path "$paramsKey\RFC1156Agent" -Name 'sysContact'  -Value $contact     -Type String
    Set-RegValue -Path "$paramsKey\RFC1156Agent" -Name 'sysLocation' -Value $location    -Type String
    Set-RegValue -Path "$paramsKey\RFC1156Agent" -Name 'sysServices' -Value $sysServices -Type DWord

    if ($trapRcvs.Count -gt 0) {
        # Внимание: Windows-агент отправляет trap в формате SNMPv1 — коллектор должен принимать v1.
        Set-RegStringList -Path "$paramsKey\TrapConfiguration\$trapComm" -Values $trapRcvs
    } else {
        Write-Log 'Trap-получатели не заданы — работа только в режиме polling'
    }
    #endregion

    #region ============ 7. Службы ============
    $svc = Get-Service -Name SNMP -ErrorAction SilentlyContinue
    if (-not $svc) {
        if ($CheckOnly) { Write-Log 'CHECK-ONLY: службы SNMP ещё нет (FoD не установлен)' 'WARN' }
        else { throw 'Служба SNMP не найдена: FoD не установился корректно.' }
    } else {
        if ($svc.StartType -ne 'Automatic') {
            $script:Changed = $true
            if (-not $CheckOnly) { Set-Service -Name SNMP -StartupType Automatic; Write-Log 'Служба SNMP: StartupType=Automatic' }
        }
        if (-not $CheckOnly) {
            # Автоперезапуск при падении: 3 попытки с интервалом 60 с, счётчик сбрасывается через сутки.
            & sc.exe failure SNMP reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

            $svc = Get-Service -Name SNMP
            if ($svc.Status -ne 'Running') { Start-Service SNMP; Write-Log 'Служба SNMP запущена'; $script:Changed = $true }
            elseif ($script:Changed)       { Restart-Service SNMP -Force; Write-Log 'Служба SNMP перезапущена (применение настроек)' }

            # Приём trap на рабочей станции не нужен — уменьшаем поверхность атаки.
            if ($noTrapSvc -and (Get-Service SNMPTRAP -ErrorAction SilentlyContinue)) {
                Stop-Service SNMPTRAP -Force -ErrorAction SilentlyContinue
                Set-Service  SNMPTRAP -StartupType Disabled
                Write-Log 'Служба SNMPTRAP (приём trap) отключена'
            }
        }
    }
    #endregion

    #region ============ 8. Брандмауэр ============
    Set-FwRule -Name $fwInName -DisplayName 'SNMP telemetry: polling from monitoring (UDP 161)' `
               -Direction Inbound -Protocol UDP -LocalPort 161 -RemoteAddress $managers `
               -Profiles $profiles -Service 'SNMP'

    if ($trapRcvs.Count -gt 0) {
        Set-FwRule -Name $fwOutName -DisplayName 'SNMP telemetry: traps to monitoring (UDP 162)' `
                   -Direction Outbound -Protocol UDP -RemotePort 162 -RemoteAddress $trapRcvs `
                   -Profiles $profiles -Service 'SNMP'
    }

    # Отключаем «широкие» разрешающие правила для UDP 161 (в т.ч. встроенные
    # "SNMP Service (UDP In)", имя которых локализовано — ищем по фильтру портов).
    if ($killBad -and -not $CheckOnly) {
        $ours = @($fwInName, $fwOutName)
        $wide = Get-NetFirewallPortFilter -Protocol UDP -ErrorAction SilentlyContinue |
                Where-Object { [string]$_.LocalPort -eq '161' } |
                Get-NetFirewallRule -ErrorAction SilentlyContinue |
                Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and
                               $_.Enabled -eq 'True' -and $ours -notcontains $_.Name }
        foreach ($r in $wide) {
            Disable-NetFirewallRule -Name $r.Name | Out-Null
            $script:Changed = $true
            Write-Log "FW   отключено небезопасное правило '$($r.DisplayName)'"
        }
    }
    #endregion

    #region ============ 9. Самопроверка ============
    if (-not $CheckOnly) {
        Start-Sleep -Seconds 2
        $svc = Get-Service -Name SNMP -ErrorAction SilentlyContinue
        if ($svc) {
            $report.ServiceState = [string]$svc.Status
            $report.StartType    = [string]$svc.StartType
        }
        $snmpPids = @(Get-Process -Name snmp -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
        $eps = @(Get-NetUDPEndpoint -LocalPort 161 -ErrorAction SilentlyContinue |
                 Where-Object { $snmpPids -contains $_.OwningProcess })
        $report.Listening161 = ($eps.Count -gt 0)
        if (-not $report.Listening161) { Write-Log 'snmp.exe не слушает UDP 161 — проверьте лог службы и System Event Log' 'WARN' }

        $report.Status = if ($report.ServiceState -eq 'Running' -and $report.Listening161 -and
                             -not ($script:Notes -match '^ERROR')) { 'OK' } else { 'WARN' }
    } else {
        $report.Status = if ($script:Changed) { 'DRIFT' } else { 'OK' }
    }
    #endregion
}
catch {
    $report.Status = 'ERROR'
    Write-Log $_.Exception.Message 'ERROR'
    Write-Log ($_.ScriptStackTrace) 'ERROR'
}
finally {
    $report.Changed = $script:Changed
    $report.Notes   = ($script:Notes -join ' | ')
    Write-Log "Итог: $($report.Status) Changed=$($script:Changed)"
    [pscustomobject]$report      # объект уйдёт оркестратору по WinRM
}
