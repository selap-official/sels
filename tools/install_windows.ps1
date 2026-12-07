<#
SelS Windows 설치 스크립트 (관리자 PowerShell 에서 실행)

  설치:   powershell -ExecutionPolicy Bypass -File tools\install_windows.ps1
  제거:   powershell -ExecutionPolicy Bypass -File tools\install_windows.ps1 -Uninstall

하는 일 (모두 자동)
  1. Python 의존성 설치 (requirements.txt)
  2. 부팅 시 SYSTEM 권한으로 SelS 를 실행하는 예약 작업 'SelS' 등록 (중단되면 1분 후 자동 재시작)
  3. 설치 폴더를 관리자/SYSTEM 만 고칠 수 있게 제한 (SYSTEM 으로 실행되는 코드 보호. 끄려면 -NoLock)
  4. 보안 감사 정책 권장값 적용 (프로세스 생성 + 명령줄, 로그온, 계정·그룹, Kerberos, AD 변경, 공유 폴더 접근,
     예약 작업, 감사 정책 변경) + 작업 스케줄러·Defender 운영 로그 켜기 + 로그 크기 늘리기   -NoAudit 로 건너뜀
  5. Sysmon 설치 여부를 물어봄 (Microsoft Sysinternals 공식 배포본을 내려받아 Microsoft 서명을 확인한 뒤
     tools\sysmon\sels-sysmon.xml 설정으로 설치. 이미 설치되어 있으면 설정만 갱신할지 물어봄.
     설치하려면 Sysinternals 소프트웨어 사용 약관에 동의해야 함: https://learn.microsoft.com/sysinternals/license-terms)
     -WithSysmon 은 약관에 동의한 것으로 보고 묻지 않고 설치, -NoSysmon 은 건너뜀. 답하지 않으면 설치하지 않음
  6. 첫 실행 때 자동으로: 이 PC 의 로그(Windows 이벤트·IIS·방화벽) 연결, HTTPS 인증서 생성, 매일 백업, 감시 중단 알림
  7. AI 설명용 모델 설치 여부를 물어봄 (PC 사양에 맞는 단계를 골라 Ollama 와 모델을 내려받음. 수 GB)
     -WithLLM 은 묻지 않고 설치, -NoLLM 은 건너뜀. 설치하지 않아도 탐지·차단·대응 안내는 그대로 동작
  8. 브라우저로 관리 화면을 열어 줌 → 로그인하면 '알림 받을 메일 주소' 설정 화면이 나옴
     설치 후 14일은 '익히는 기간': 자동 차단을 승인 대기로 돌리고 이 회사의 평소 모습을 익힘 (운영 관리 → 익히는 기간)
#>
param([switch]$Uninstall, [switch]$NoAudit, [switch]$NoLock, [switch]$NoSysmon, [switch]$WithSysmon, [switch]$WithLLM, [switch]$NoLLM)

$ErrorActionPreference = 'Stop'
$TaskName = 'SelS'
$Root = Split-Path -Parent $PSScriptRoot
$Data = Join-Path $Root 'data'
# 이 설치 스크립트가 Sysmon 을 새로 설치했다는 표시 (제거할 때 우리가 설치한 것만 지운다)
$SysmonMark = Join-Path $Data 'sysmon_installed_by_sels.txt'

function Find-SysmonExe {
    # 서비스 이름은 보통 Sysmon64 / Sysmon. 실행 파일 경로는 서비스 정보에서 읽는다.
    foreach ($n in 'Sysmon64', 'Sysmon') {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
        if ($svc -and $svc.PathName) {
            $p = $svc.PathName.Trim()
            if ($p -match '^"([^"]+)"') { $p = $Matches[1] } elseif ($p -match '^(\S+\.exe)') { $p = $Matches[1] }
            if (Test-Path $p) { return $p }
        }
    }
    return $null
}

function Install-SelsSysmon {
    $cfg = Join-Path $PSScriptRoot 'sysmon\sels-sysmon.xml'
    if (-not (Test-Path $cfg)) { throw "Sysmon 설정 파일이 없습니다: $cfg" }
    $exe = Find-SysmonExe
    if ($exe) {
        Write-Host "Sysmon 이 이미 설치되어 있습니다 ($exe). SelS 설정으로 갱신합니다."
        & $exe -c $cfg | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Sysmon 설정 갱신 실패 (코드 $LASTEXITCODE)" }
        Write-Host 'Sysmon 설정을 갱신했습니다.'
        return
    }
    Write-Host 'Sysmon 을 Microsoft 공식 사이트에서 내려받습니다 (download.sysinternals.com)...'
    $tmp = Join-Path $env:TEMP ('sels-sysmon-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $zip = Join-Path $tmp 'Sysmon.zip'
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $name = if ([Environment]::Is64BitOperatingSystem) { 'Sysmon64.exe' } else { 'Sysmon.exe' }
        $exe = Join-Path $tmp $name
        if (-not (Test-Path $exe)) { throw "압축 파일 안에 $name 이 없습니다" }
        # 서명 확인: 유효한 Authenticode 서명이고 서명자가 Microsoft 여야만 실행한다
        $sig = Get-AuthenticodeSignature -FilePath $exe
        $subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        if ($sig.Status -ne 'Valid' -or $subj -notmatch 'O=Microsoft Corporation') {
            throw "Sysmon 서명이 올바르지 않아 설치하지 않습니다 (상태: $($sig.Status), 서명자: $subj)"
        }
        Write-Host "서명 확인: $subj"
        & $exe -accepteula -i $cfg | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Sysmon 설치 실패 (코드 $LASTEXITCODE)" }
        New-Item -ItemType Directory -Force -Path $Data | Out-Null
        Set-Content -Path $SysmonMark -Value (Get-Date).ToString('o') -Encoding UTF8
        Write-Host 'Sysmon 을 설치했습니다 (로그: Microsoft-Windows-Sysmon/Operational).'
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '관리자 권한 PowerShell 에서 실행해 주세요.' -ForegroundColor Red
    exit 1
}

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "예약 작업 '$TaskName' 을 제거했습니다. (데이터 폴더 data\ 는 남겨 두었습니다)"
    } else {
        Write-Host '설치된 SelS 작업이 없습니다.'
    }
    # Sysmon 은 이 스크립트가 설치한 경우에만 제거 (원래 쓰던 Sysmon 은 그대로 둠)
    if (Test-Path $SysmonMark) {
        $exe = Find-SysmonExe
        if ($exe) { & $exe -u | Out-Null; Write-Host 'SelS 가 설치했던 Sysmon 을 제거했습니다.' }
        Remove-Item -Force $SysmonMark -ErrorAction SilentlyContinue
    }
    exit 0
}

$RunPy = Join-Path $Root 'run.py'
if (-not (Test-Path $RunPy)) { Write-Host "run.py 를 찾을 수 없습니다: $RunPy" -ForegroundColor Red; exit 1 }

$Python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $Python -or $Python -like '*WindowsApps*') {
    Write-Host 'Python 3.10 이상을 설치한 뒤 다시 실행하세요: winget install Python.Python.3.12' -ForegroundColor Red
    exit 1
}
Write-Host "Python: $Python"

Write-Host '의존성 설치 중...'
& $Python -m pip install --disable-pip-version-check -q -r (Join-Path $Root 'requirements.txt')
if ($LASTEXITCODE -ne 0) { Write-Host 'pip 설치 실패' -ForegroundColor Red; exit 1 }

if (-not (Test-Path (Join-Path $Root 'config.yaml'))) {
    Copy-Item (Join-Path $Root 'config.example.yaml') (Join-Path $Root 'config.yaml')
    Write-Host 'config.yaml 을 만들었습니다. 로그 경로·HTTPS·백업은 첫 실행 때 자동으로 설정됩니다.'
}

# 데이터 폴더는 관리자/SYSTEM 만 접근 (비밀번호·DB 보호)
New-Item -ItemType Directory -Force -Path $Data | Out-Null
& icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# 프로그램 폴더 전체: SYSTEM 권한으로 실행되는 코드이므로 일반 사용자가 고칠 수 없어야 한다.
# (일반 사용자는 읽기·실행만. 설정 파일에는 비밀값이 들어갈 수 있어 관리자/SYSTEM 만 읽게 한다.)
if ($NoLock) {
    Write-Host "경고: -NoLock 으로 폴더 권한을 제한하지 않았습니다. 일반 사용자가 $Root 의 파일을 고칠 수 있으면 SYSTEM 권한을 얻을 수 있습니다." -ForegroundColor Yellow
} else {
    Write-Host "설치 폴더($Root)를 관리자만 고칠 수 있게 제한합니다. (이후 파일 수정은 관리자 권한으로 해야 합니다. 원하지 않으면 -NoLock)"
    & icacls $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "경고: $Root 폴더 권한을 제한하지 못했습니다. 직접 확인하세요." -ForegroundColor Yellow }
    $Cfg = Join-Path $Root 'config.yaml'
    & icacls $Cfg /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
}

# 일반 사용자가 쓸 수 있는 위치(예: 사용자 프로필)에 설치된 Python 은 SYSTEM 작업에 쓰면 안 된다.
$userWritable = $false
try {
    $acl = Get-Acl -LiteralPath (Split-Path -Parent $Python)
    foreach ($r in $acl.Access) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        $w = [Security.AccessControl.FileSystemRights]'Write, Modify, FullControl, CreateFiles, AppendData'
        if (($r.FileSystemRights -band $w) -eq 0) { continue }
        try { $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
        # SYSTEM, Administrators, TrustedInstaller, CREATOR OWNER 는 제외
        if ($sid -in 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0' -or $sid -like 'S-1-5-80-*') { continue }
        $userWritable = $true
    }
} catch { }
if ($Python -like "$env:USERPROFILE*" -or $Python -like '*\AppData\*') { $userWritable = $true }
if ($userWritable) {
    Write-Host ''
    Write-Host "경고: Python 이 일반 사용자가 고칠 수 있는 위치에 있습니다: $Python" -ForegroundColor Yellow
    Write-Host '      이 파이썬을 SYSTEM 권한 작업에 쓰면, 그 사용자가 SYSTEM 권한을 얻을 수 있습니다.' -ForegroundColor Yellow
    Write-Host '      "모든 사용자용"(C:\Program Files\Python3xx)으로 다시 설치한 뒤 실행하는 것을 권장합니다.' -ForegroundColor Yellow
    $go = Read-Host '그래도 계속할까요? [y/N]'
    if ($go -notmatch '^[Yy]') { exit 1 }
}

$action = New-ScheduledTaskAction -Execute $Python -Argument "`"$RunPy`"" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -StartWhenAvailable
$sys = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Principal $sys -Description 'SelS 보안관제' -Force | Out-Null
Write-Host "예약 작업 '$TaskName' 등록 완료 (부팅 시 자동 실행)."

if (-not $NoAudit) {
    Write-Host '탐지에 필요한 Windows 감사 정책과 운영 로그를 켭니다 (-NoAudit 로 건너뜀).'
    if ($true) {
        # 하위 범주 이름은 OS 언어에 따라 달라지므로 GUID 로 지정
        & auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null  # 프로세스 생성
        & auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null  # 로그온
        & auditpol /set /subcategory:'{0CCE9235-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null  # 사용자 계정 관리
        & auditpol /set /subcategory:'{0CCE9237-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null  # 보안 그룹 관리
        # 아래는 수집기(Security 채널)가 읽는 나머지 이벤트를 만들기 위한 것. s=성공, f=실패 기록
        $extra = @(
            @('{0CCE923F-69AE-11D9-BED3-505054503030}', 'sf', '자격 증명 유효성 검사 (4776 NTLM 인증)'),
            @('{0CCE9242-69AE-11D9-BED3-505054503030}', 'sf', 'Kerberos 인증 서비스 (4768/4771, AS-REP 로스팅)'),
            @('{0CCE9240-69AE-11D9-BED3-505054503030}', 'sf', 'Kerberos 서비스 티켓 작업 (4769, Kerberoasting)'),
            @('{0CCE921B-69AE-11D9-BED3-505054503030}', 's',  '특수 로그온 (4672 관리자 권한 로그온)'),
            @('{0CCE921C-69AE-11D9-BED3-505054503030}', 'sf', '기타 로그온/로그오프 (4648 명시적 자격 증명)'),
            @('{0CCE9236-69AE-11D9-BED3-505054503030}', 's',  '컴퓨터 계정 관리 (4742)'),
            @('{0CCE923A-69AE-11D9-BED3-505054503030}', 's',  '기타 계정 관리 (4765/4781/4794)'),
            @('{0CCE923C-69AE-11D9-BED3-505054503030}', 's',  'DS(AD) 변경 (5136/5137, 도메인 컨트롤러에서만 의미)'),
            @('{0CCE923B-69AE-11D9-BED3-505054503030}', 's',  'DS(AD) 접근 (4662 DCSync, 도메인 컨트롤러에서만 의미)'),
            @('{0CCE9224-69AE-11D9-BED3-505054503030}', 'sf', '파일 공유 (5140)'),
            @('{0CCE9244-69AE-11D9-BED3-505054503030}', 'f',  '세부 파일 공유 (5145, 실패만: 성공은 양이 매우 많음)'),
            @('{0CCE9227-69AE-11D9-BED3-505054503030}', 's',  '기타 개체 액세스 (4698/4699/4702 예약 작업)'),
            @('{0CCE921D-69AE-11D9-BED3-505054503030}', 's',  '파일 시스템 (4656/4663, SACL 을 건 파일만 기록)'),
            @('{0CCE921E-69AE-11D9-BED3-505054503030}', 's',  '레지스트리 (4657, SACL 을 건 키만 기록)'),
            @('{0CCE922F-69AE-11D9-BED3-505054503030}', 's',  '감사 정책 변경 (4719)'),
            @('{0CCE9230-69AE-11D9-BED3-505054503030}', 's',  '인증 정책 변경 (4739/4704)'),
            @('{0CCE9211-69AE-11D9-BED3-505054503030}', 's',  '보안 시스템 확장 (4697 서비스 설치)')
        )
        foreach ($a in $extra) {
            $sw = @()
            if ($a[1] -match 's') { $sw += '/success:enable' }
            if ($a[1] -match 'f') { $sw += '/failure:enable' }
            & auditpol /set "/subcategory:$($a[0])" @sw | Out-Null
            if ($LASTEXITCODE -ne 0) { Write-Host "  감사 정책 설정 실패: $($a[2])" -ForegroundColor Yellow }
        }
        # 기본으로 꺼져 있는 운영 로그 켜기 (작업 스케줄러는 기본 꺼짐, Defender 는 누가 꺼 두었을 때 대비)
        foreach ($ch in 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-Windows Defender/Operational') {
            & wevtutil sl $ch /e:true | Out-Null
        }
        # 기록할 이벤트가 늘어나므로 로그 크기를 늘려 오래된 기록이 너무 빨리 밀려나지 않게 한다 (지금보다 작게는 안 바꿈)
        $sizes = @{ 'Security' = 512MB; 'Microsoft-Windows-PowerShell/Operational' = 128MB;
                    'Microsoft-Windows-TaskScheduler/Operational' = 64MB }
        foreach ($ch in $sizes.Keys) {
            $cur = (Get-WinEvent -ListLog $ch -ErrorAction SilentlyContinue).MaximumSizeInBytes
            if ($cur -and $cur -lt $sizes[$ch]) { & wevtutil sl $ch "/ms:$($sizes[$ch])" | Out-Null }
        }
        $k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
        New-Item -Force -Path $k | Out-Null
        Set-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
        $k2 = 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        New-Item -Force -Path $k2 | Out-Null
        Set-ItemProperty -Path $k2 -Name EnableScriptBlockLogging -Value 1 -Type DWord
        Write-Host '감사 정책을 적용했습니다.'
    }
}

# Sysmon 은 Microsoft 의 별도 소프트웨어이고 사용 약관이 따로 있다. 사용자가 동의한 경우에만 내려받아 설치한다.
$SysmonGo = $false
if ($NoSysmon) {
    Write-Host 'Sysmon 설치를 건너뜁니다 (-NoSysmon).'
} elseif ($WithSysmon) {
    $SysmonGo = $true
} else {
    Write-Host ''
    Write-Host 'Sysmon(Microsoft Sysinternals)을 설치하면 네트워크 연결·DLL 로드·레지스트리·파일 생성까지 감시할 수 있습니다.'
    if (Find-SysmonExe) {
        $ans = Read-Host '이미 설치된 Sysmon 의 설정을 SelS 용 설정으로 바꿀까요? (지금 쓰는 설정은 덮어씁니다) [y/N]'
    } else {
        Write-Host '  Microsoft 사이트에서 내려받으며, 설치하려면 Sysinternals 소프트웨어 사용 약관에 동의해야 합니다.'
        Write-Host '  약관: https://learn.microsoft.com/sysinternals/license-terms'
        $ans = Read-Host '약관에 동의하고 Sysmon 을 설치할까요? [y/N]'
    }
    $SysmonGo = ($ans -match '^(y|yes|예|네)$')
    if (-not $SysmonGo) {
        Write-Host 'Sysmon 은 설치하지 않습니다. Sysmon 이 필요한 탐지 규칙은 동작하지 않고, 나머지 감시는 그대로 동작합니다.'
        Write-Host '  나중에 설치하려면: powershell -ExecutionPolicy Bypass -File tools\install_windows.ps1 -WithSysmon'
    }
}
if ($SysmonGo) {
    # Sysmon 이 있어야 네트워크 연결·DLL 로드·레지스트리·파일 생성 등 Windows 탐지 규칙의 대부분이 동작한다
    try {
        Install-SelsSysmon
        $cur = (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue).MaximumSizeInBytes
        if ($cur -and $cur -lt 256MB) { & wevtutil sl 'Microsoft-Windows-Sysmon/Operational' "/ms:$(256MB)" | Out-Null }
    } catch {
        Write-Host "Sysmon 설치를 건너뜁니다: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host '  (나머지 감시는 그대로 동작합니다. 나중에 이 스크립트를 다시 실행하면 다시 시도합니다)'
    }
}

# ---- AI 설명용 모델 (선택)
if (-not $NoLLM) {
    try {
        $info = & $Python $RunPy --llm-info
        $info | Where-Object { $_ -notlike 'MODEL=*' } | ForEach-Object { Write-Host $_ }
        $Model = (($info | Where-Object { $_ -like 'MODEL=*' } | Select-Object -Last 1) -replace '^MODEL=', '').Trim()
        if (-not $Model) {
            Write-Host 'AI 모델 설치를 건너뜁니다 (사양 부족).' -ForegroundColor Yellow
        } else {
            $go = if ($WithLLM) { 'y' } else { Read-Host "AI 설명용 모델 $Model 을 설치할까요? 인터넷에서 수 GB 를 내려받습니다 [y/N]" }
            if ($go -match '^[yY]') {
                $ollama = (Get-Command ollama -ErrorAction SilentlyContinue).Source
                if (-not $ollama) {
                    if (Get-Command winget -ErrorAction SilentlyContinue) {
                        Write-Host 'Ollama 를 설치합니다 (winget, 공식 배포본)...'
                        & winget install -e --id Ollama.Ollama --accept-source-agreements --accept-package-agreements
                        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
                        $ollama = (Get-Command ollama -ErrorAction SilentlyContinue).Source
                    }
                    if (-not $ollama) {
                        Write-Host '  Ollama 를 자동으로 설치하지 못했습니다. https://ollama.com/download 에서 설치한 뒤' -ForegroundColor Yellow
                        Write-Host "  'ollama pull $Model' 을 실행하세요. 관제는 AI 설명 없이 먼저 동작합니다."
                    }
                }
                if ($ollama) {
                    Write-Host "모델 $Model 을 내려받습니다 (회선에 따라 몇 분~수십 분)..."
                    & $ollama pull $Model
                    if ($LASTEXITCODE -eq 0) { Write-Host "AI 모델 준비 완료: $Model" -ForegroundColor Green }
                    else { Write-Host "  모델을 내려받지 못했습니다. 나중에 'ollama pull $Model' 을 실행하세요." -ForegroundColor Yellow }
                    Write-Host '  ※ Ollama 는 로그인한 사용자 화면에서 실행됩니다. 로그아웃 상태로 두는 서버라면 Ollama 를 서비스로 등록하세요.'
                }
            } else {
                Write-Host "  건너뜀. 나중에 설치하려면: ollama pull $Model  (또는 이 스크립트를 -WithLLM 으로 다시 실행)"
            }
        }
    } catch {
        Write-Host "AI 모델 설치를 건너뜁니다: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Start-ScheduledTask -TaskName $TaskName
Write-Host '시작했습니다. 첫 실행은 HTTPS 인증서를 만드느라 10초쯤 걸립니다.'
$Url = 'https://127.0.0.1:8787/'
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 8787); $c.Close(); break } catch {}
}
Write-Host ''
Write-Host "관리 화면: $Url" -ForegroundColor Green
Write-Host "  - 브라우저가 '안전하지 않음' 경고를 띄우면 '고급 → 계속'을 누르세요 (이 PC 가 직접 만든 인증서라서 그렇습니다)"
Write-Host "  - 아이디 admin / 초기 비밀번호: $Data\admin_password.txt (관리자만 열람 가능, 첫 로그인 때 바꿉니다)"
Write-Host "  - 로그인하면 '알림 받을 메일 주소' 설정 화면이 바로 나옵니다"
Write-Host "  - 설치 후 14일은 '익히는 기간'입니다. 자동 차단은 승인 대기로 올라오고, 경보에 '오탐' 표시를 해 두면 기간이 끝날 때 정리를 제안합니다"
Start-Process $Url
