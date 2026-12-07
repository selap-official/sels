"""정상(benign) 이벤트 모음 생성기.

tests/data/benign/*.yml 을 만든다. 중소기업 한 곳의 평범한 하루에 나오는 로그를 흉내 낸 합성 데이터이며,
tools/sigma_build.py 가 모든 규칙을 이 모음에 돌려서 한 건이라도 탐지하면 "오탐"으로 실패시킨다.

결정적(seed 고정)이므로 다시 실행해도 같은 파일이 나온다.
사용: python tools/gen_benign.py [--check]   (--check: 파일을 쓰지 않고 모든 이벤트가 파싱되는지만 확인)

IP 는 문서용 대역(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)과 사설 대역만,
도메인은 example.com / *.test 만, 사용자 이름은 가짜만 쓴다.
"""
from __future__ import annotations

import argparse
import os
import random
import sys
from urllib.parse import quote

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "tests", "data", "benign")
SEED = 20261204

R = random.Random(SEED)

USERS = ["kim.minsu", "lee.jiyoung", "park.sungho", "choi.yuna", "jung.daeho", "kang.hyejin",
         "yoon.jaewon", "han.soyeon", "seo.taeyang", "lim.eunji"]
ADMINS = ["it.admin", "park.admin"]
DOMAIN = "CORP"
WS = [f"PC-{d}{i:02d}" for d in ("SALES", "ACCT", "DEV", "HR", "MGMT") for i in range(1, 5)]
LAN = [f"192.168.10.{i}" for i in range(20, 80)]
SERVER_LAN = ["192.168.10.5", "192.168.10.6", "192.168.10.7", "10.0.0.10", "10.0.0.11"]
INET = [f"203.0.113.{i}" for i in range(2, 250, 7)] + [f"198.51.100.{i}" for i in range(3, 250, 11)]
CLIENTS = [f"198.51.100.{i}" for i in range(10, 250, 3)] + [f"192.0.2.{i}" for i in range(10, 250, 9)]

PF = r"C:\Program Files"
PF86 = r"C:\Program Files (x86)"
SYS32 = r"C:\Windows\System32"


def hx(n):
    return "".join(R.choice("0123456789ABCDEF") for _ in range(n))


def guid():
    return "{" + f"{hx(8)}-{hx(4)}-{hx(4)}-{hx(4)}-{hx(12)}" + "}"


def utc(h=None):
    h = R.randint(0, 9) if h is None else h  # 09~18시 KST = 00~09 UTC
    return f"2026-12-0{R.randint(1, 4)} {h:02d}:{R.randint(0, 59):02d}:{R.randint(0, 59):02d}.{R.randint(0, 999):03d}"


def user_home(u):
    return rf"C:\Users\{u}"


# =============================================================================== Windows 프로세스 목록
def procs(u):
    """(Image, CommandLine, ParentImage, ParentCommandLine, 사용자, 회사, 설명, OriginalFileName, 무결성)."""
    H = user_home(u)
    ad = H + r"\AppData"
    doc = R.choice(["견적서_2026Q4.hwp", "회의록_1203.hwp", "인사발령_공문.hwp", "사업계획서_v3.hwpx",
                    "급여명세_안내.hwp", "거래처목록.hwp", "주간보고_영업1팀.hwp"])
    xls = R.choice(["매출현황_11월.xlsx", "재고관리.xlsx", "budget_2027.xlsx", "출장비정산.xlsx"])
    word = R.choice(["계약서_초안.docx", "proposal_final.docx", "보도자료.docx"])
    ppt = R.choice(["주간회의.pptx", "제품소개서.pptx", "교육자료_보안.pptx"])
    pdf = R.choice(["세금계산서_202611.pdf", "manual.pdf", "공고문.pdf", "invoice_8812.pdf"])
    explorer = r"C:\Windows\explorer.exe"
    svch = SYS32 + r"\svchost.exe"
    chrome = PF + r"\Google\Chrome\Application\chrome.exe"
    edge = PF86 + r"\Microsoft\Edge\Application\msedge.exe"
    office = PF + r"\Microsoft Office\root\Office16"
    hwp = PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe"
    kakao = PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe"
    teams = ad + r"\Local\Microsoft\Teams\current\Teams.exe"
    onedrive = ad + r"\Local\Microsoft\OneDrive\OneDrive.exe"
    zoom = ad + r"\Roaming\Zoom\bin\Zoom.exe"
    v3 = PF + r"\AhnLab\V3Lite40"
    alyac = PF + r"\ESTsoft\ALYac"
    ccm = r"C:\Windows\CCM"
    ps = SYS32 + r"\WindowsPowerShell\v1.0\powershell.exe"
    cmd = SYS32 + r"\cmd.exe"
    mpcmd = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe"
    L = []

    def add(img, cl, par, pcl="", usr=None, comp="", desc="", ofn="", il="Medium", w=1):
        for _ in range(w):
            L.append((img, cl, par, pcl, usr or f"{DOMAIN}\\{u}", comp, desc, ofn, il))

    add(chrome, f'"{chrome}" ', explorer, explorer, comp="Google LLC", desc="Google Chrome", ofn="chrome.exe", w=3)
    add(chrome, f'"{chrome}" --type=renderer --lang=ko --renderer-client-id={R.randint(5, 90)} --field-trial-handle=1880,i,{R.randint(10**15, 10**16)}',
        chrome, f'"{chrome}"', comp="Google LLC", desc="Google Chrome", ofn="chrome.exe", w=3)
    add(chrome, f'"{chrome}" --type=gpu-process --gpu-preferences=UAAAAAAAAADgAAAYAAAAAAAAAAAAAAAAAABgAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --mojo-platform-channel-handle=1900',
        chrome, f'"{chrome}"', comp="Google LLC", desc="Google Chrome", ofn="chrome.exe")
    add(edge, f'"{edge}" --single-argument https://intranet.example.com/notice', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft Edge", ofn="msedge.exe", w=2)
    add(edge, f'"{edge}" --type=utility --utility-sub-type=network.mojom.NetworkService --lang=ko --service-sandbox-type=none',
        edge, f'"{edge}"', comp="Microsoft Corporation", desc="Microsoft Edge", ofn="msedge.exe")
    add(hwp, f'"{hwp}" "{H}\\Documents\\{doc}"', explorer, explorer, comp="Hancom Inc.", desc="한글", ofn="Hwp.exe", w=3)
    add(hwp, f'"{hwp}" "{H}\\Downloads\\{doc}"', kakao, f'"{kakao}"', comp="Hancom Inc.", desc="한글", ofn="Hwp.exe")
    add(PF86 + r"\HNC\Office 2022\HOffice120\Bin\HCell.exe", f'"{PF86}\\HNC\\Office 2022\\HOffice120\\Bin\\HCell.exe" "{H}\\Documents\\{xls.replace(".xlsx", ".cell")}"',
        explorer, explorer, comp="Hancom Inc.", desc="한셀", ofn="HCell.exe")
    add(PF86 + r"\HNC\Office 2022\HncUpdate\HncUpdate.exe", f'"{PF86}\\HNC\\Office 2022\\HncUpdate\\HncUpdate.exe" /silent',
        svch, "svchost.exe -k netsvcs -p -s Schedule", usr="NT AUTHORITY\\SYSTEM", comp="Hancom Inc.", desc="한컴 업데이트", ofn="HncUpdate.exe", il="System")
    add(office + r"\EXCEL.EXE", f'"{office}\\EXCEL.EXE" "{H}\\Documents\\{xls}"', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft Excel", ofn="Excel.exe", w=2)
    add(office + r"\WINWORD.EXE", f'"{office}\\WINWORD.EXE" /n "{H}\\Documents\\{word}" /o ""', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft Word", ofn="WinWord.exe", w=2)
    add(office + r"\POWERPNT.EXE", f'"{office}\\POWERPNT.EXE" "{H}\\Desktop\\{ppt}"', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft PowerPoint", ofn="POWERPNT.EXE")
    add(office + r"\OUTLOOK.EXE", f'"{office}\\OUTLOOK.EXE" ', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft Outlook", ofn="Outlook.exe", w=2)
    add(PF + r"\Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe",
        f'"{PF}\\Common Files\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe" /frequentupdate SCHEDULEDTASK displaylevel=False',
        svch, "svchost.exe -k netsvcs -p -s Schedule", usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation",
        desc="Microsoft Office Click-to-Run Client", ofn="OfficeC2RClient.exe", il="System")
    add(kakao, f'"{kakao}" ', explorer, explorer, comp="Kakao Corp.", desc="KakaoTalk", ofn="KakaoTalk.exe", w=2)
    add(PF86 + r"\Kakao\KakaoTalk\KakaoUpdate.exe", f'"{PF86}\\Kakao\\KakaoTalk\\KakaoUpdate.exe" /check',
        kakao, f'"{kakao}"', comp="Kakao Corp.", desc="KakaoTalk Updater", ofn="KakaoUpdate.exe")
    add(teams, f'"{teams}" --process-start-time=13377{R.randint(100000, 999999)} --system-initiated', explorer, explorer,
        comp="Microsoft Corporation", desc="Microsoft Teams", ofn="Teams.exe")
    add(onedrive, f'"{onedrive}" /background', explorer, explorer, comp="Microsoft Corporation",
        desc="Microsoft OneDrive", ofn="OneDrive.exe", w=2)
    add(zoom, f'"{zoom}" "--url=zoommtg://zoom.example.com/join?action=join&confno=8{R.randint(10**8, 10**9)}"',
        chrome, f'"{chrome}"', comp="Zoom Video Communications, Inc.", desc="Zoom Meetings", ofn="Zoom.exe")
    add(PF + r"\Adobe\Acrobat DC\Acrobat\Acrobat.exe", f'"{PF}\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe" "{H}\\Downloads\\{pdf}"',
        explorer, explorer, comp="Adobe Inc.", desc="Adobe Acrobat", ofn="Acrobat.exe", w=2)
    add(PF86 + r"\Common Files\Adobe\ARM\1.0\AdobeARM.exe", f'"{PF86}\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe" ',
        svch, "svchost.exe -k netsvcs -p -s Schedule", usr="NT AUTHORITY\\SYSTEM", comp="Adobe Inc.",
        desc="Adobe Reader and Acrobat Manager", ofn="AdobeARM.exe", il="System")
    add(PF86 + r"\Common Files\Java\Java Update\jusched.exe", f'"{PF86}\\Common Files\\Java\\Java Update\\jusched.exe"',
        explorer, explorer, comp="Oracle Corporation", desc="Java Update Scheduler", ofn="jusched.exe")
    add(PF + r"\Java\jre-1.8\bin\javaw.exe", f'"{PF}\\Java\\jre-1.8\\bin\\javaw.exe" -jar "C:\\ERP\\client\\erp-client.jar"',
        explorer, explorer, comp="Oracle Corporation", desc="Java(TM) Platform SE binary", ofn="javaw.exe")
    add(v3 + r"\V3Lite.exe", f'"{v3}\\V3Lite.exe" /tray', explorer, explorer, comp="AhnLab, Inc.", desc="V3 Lite", ofn="V3Lite.exe")
    add(v3 + r"\V3LiteUp.exe", f'"{v3}\\V3LiteUp.exe" /auto', PF + r"\AhnLab\V3Lite40\V3LSvc.exe", f'"{v3}\\V3LSvc.exe"',
        usr="NT AUTHORITY\\SYSTEM", comp="AhnLab, Inc.", desc="V3 Lite Update", ofn="V3LiteUp.exe", il="System", w=2)
    add(alyac + r"\AYCUpdate.exe", f'"{alyac}\\AYCUpdate.exe" /silent /schedule', alyac + r"\AYCAgent.exe", f'"{alyac}\\AYCAgent.exe"',
        usr="NT AUTHORITY\\SYSTEM", comp="ESTsoft Corp.", desc="알약 업데이트", ofn="AYCUpdate.exe", il="System", w=2)
    add(mpcmd, f'"{mpcmd}" Scan -ScheduleJob -ScanTrigger 55', svch, "svchost.exe -k netsvcs -p -s Schedule",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Microsoft Malware Protection Command Line Utility",
        ofn="MpCmdRun.exe", il="System")
    add(mpcmd, f'"{mpcmd}" -SignatureUpdate -MMPC', svch, "svchost.exe -k netsvcs -p -s Schedule",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Microsoft Malware Protection Command Line Utility",
        ofn="MpCmdRun.exe", il="System")
    add(SYS32 + r"\wuauclt.exe", f'"{SYS32}\\wuauclt.exe" /RunHandlerComServer', svch, "svchost.exe -k netsvcs -p -s wuauserv",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Windows Update", ofn="wuauclt.exe", il="System")
    add(SYS32 + r"\usoclient.exe", f'"{SYS32}\\usoclient.exe" StartScan', svch, "svchost.exe -k netsvcs -p -s Schedule",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="UsoClient", ofn="usoclient.exe", il="System")
    add(SYS32 + r"\MoUsoCoreWorker.exe", f"{SYS32}\\MoUsoCoreWorker.exe -Embedding", svch, "svchost.exe -k DcomLaunch -p",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="MoUSO Core Worker Process", ofn="MoUsoCoreWorker.exe", il="System")
    add(SYS32 + r"\TiWorker.exe", r"C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.4585_none_7a8b8e4c5f1e0b8f\TiWorker.exe -Embedding",
        svch, "svchost.exe -k DcomLaunch -p", usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation",
        desc="Windows Modules Installer Worker", ofn="TiWorker.exe", il="System")
    add(svch, f"{SYS32}\\svchost.exe -k netsvcs -p -s BITS", SYS32 + r"\services.exe", f"{SYS32}\\services.exe",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Host Process for Windows Services", ofn="svchost.exe", il="System", w=2)
    add(svch, f"{SYS32}\\svchost.exe -k LocalServiceNetworkRestricted -p -s Dhcp", SYS32 + r"\services.exe", f"{SYS32}\\services.exe",
        usr="NT AUTHORITY\\LOCAL SERVICE", comp="Microsoft Corporation", desc="Host Process for Windows Services", ofn="svchost.exe", il="System")
    add(SYS32 + r"\taskhostw.exe", "taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}", svch, "svchost.exe -k netsvcs -p -s Schedule",
        comp="Microsoft Corporation", desc="Host Process for Windows Tasks", ofn="taskhostw.exe")
    add(SYS32 + r"\SearchProtocolHost.exe", f'"{SYS32}\\SearchProtocolHost.exe" Global\\UsGthrFltPipeMssGthrPipe5_ Global\\UsGthrCtrlFltPipeMssGthrPipe5 1 -2147483646 "Software\\Microsoft\\Windows Search" "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT; MS Search 4.0 Robot)" "C:\\ProgramData\\Microsoft\\Search\\Data\\Temp\\usgthrsvc" "DownLevelDaemon"',
        SYS32 + r"\SearchIndexer.exe", f"{SYS32}\\SearchIndexer.exe /Embedding", usr="NT AUTHORITY\\SYSTEM",
        comp="Microsoft Corporation", desc="Microsoft Windows Search Protocol Host", ofn="SearchProtocolHost.exe", il="System")
    add(SYS32 + r"\conhost.exe", r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", cmd, f'"{cmd}"',
        comp="Microsoft Corporation", desc="Console Window Host", ofn="CONHOST.EXE")
    add(SYS32 + r"\notepad.exe", f'"{SYS32}\\notepad.exe" "{H}\\Desktop\\메모.txt"', explorer, explorer,
        comp="Microsoft Corporation", desc="Notepad", ofn="NOTEPAD.EXE")
    add(SYS32 + r"\mspaint.exe", f'"{SYS32}\\mspaint.exe" "{H}\\Pictures\\캡처.png"', explorer, explorer,
        comp="Microsoft Corporation", desc="Paint", ofn="MSPAINT.EXE")
    add(SYS32 + r"\SnippingTool.exe", f'"{SYS32}\\SnippingTool.exe"', explorer, explorer,
        comp="Microsoft Corporation", desc="Snipping Tool", ofn="SnippingTool.exe")
    add(SYS32 + r"\rundll32.exe", f'"{SYS32}\\rundll32.exe" {SYS32}\\shell32.dll,Control_RunDLL "{SYS32}\\desk.cpl",,0',
        explorer, explorer, comp="Microsoft Corporation", desc="Windows host process (Rundll32)", ofn="RUNDLL32.EXE")
    add(SYS32 + r"\rundll32.exe", f'{SYS32}\\rundll32.exe {SYS32}\\shell32.dll,SHCreateLocalServerRunDll {{9aa46009-3ce0-458a-a354-715610a075e6}} -Embedding',
        svch, "svchost.exe -k DcomLaunch -p", comp="Microsoft Corporation", desc="Windows host process (Rundll32)", ofn="RUNDLL32.EXE")
    add(SYS32 + r"\rundll32.exe", f'"{SYS32}\\rundll32.exe" printui.dll,PrintUIEntry /in /n "\\\\fs01.corp.example.com\\3F-Printer"',
        explorer, explorer, comp="Microsoft Corporation", desc="Windows host process (Rundll32)", ofn="RUNDLL32.EXE")
    add(SYS32 + r"\dllhost.exe", f"{SYS32}\\dllhost.exe /Processid:{{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}}", svch,
        "svchost.exe -k DcomLaunch -p", comp="Microsoft Corporation", desc="COM Surrogate", ofn="dllhost.exe")
    add(SYS32 + r"\msiexec.exe", f'"{SYS32}\\msiexec.exe" /i "{H}\\Downloads\\7z2408-x64.msi" /qb', explorer, explorer,
        comp="Microsoft Corporation", desc="Windows® installer", ofn="msiexec.exe")
    add(SYS32 + r"\msiexec.exe", f"{SYS32}\\msiexec.exe /V", SYS32 + r"\services.exe", f"{SYS32}\\services.exe",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Windows® installer", ofn="msiexec.exe", il="System")
    add(SYS32 + r"\msiexec.exe", f'"{SYS32}\\msiexec.exe" /i "\\\\fs01.corp.example.com\\deploy$\\ERPClient_3.2.msi" /qn /norestart ALLUSERS=1',
        ccm + r"\CcmExec.exe", f'"{ccm}\\CcmExec.exe"', usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation",
        desc="Windows® installer", ofn="msiexec.exe", il="System")
    add(ccm + r"\CcmExec.exe", f'"{ccm}\\CcmExec.exe"', SYS32 + r"\services.exe", f"{SYS32}\\services.exe",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Host Process for Microsoft Configuration Manager",
        ofn="CcmExec.exe", il="System")
    add(SYS32 + r"\gpupdate.exe", "gpupdate.exe /force", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="Microsoft® Windows Group Policy Update Utility", ofn="gpupdate.exe")
    add(SYS32 + r"\gpupdate.exe", "gpupdate.exe /target:computer", svch, "svchost.exe -k netsvcs -p -s gpsvc",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Microsoft® Windows Group Policy Update Utility",
        ofn="gpupdate.exe", il="System")
    # 관리자/직원이 쓰는 평범한 명령
    add(cmd, f'"{cmd}" ', explorer, explorer, comp="Microsoft Corporation", desc="Windows Command Processor", ofn="Cmd.Exe", w=2)
    add(SYS32 + r"\ipconfig.exe", "ipconfig /all", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="IP Configuration Utility", ofn="ipconfig.exe")
    add(SYS32 + r"\ipconfig.exe", "ipconfig /flushdns", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="IP Configuration Utility", ofn="ipconfig.exe")
    add(SYS32 + r"\PING.EXE", "ping fs01.corp.example.com", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="TCP/IP Ping Command", ofn="ping.exe")
    add(SYS32 + r"\net.exe", r"net use Z: \\fs01.corp.example.com\공유 /persistent:yes", cmd, f'"{cmd}"',
        comp="Microsoft Corporation", desc="Net Command", ofn="net.exe")
    add(SYS32 + r"\net.exe", r"net use S: \\fs01.corp.example.com\scan", explorer, explorer,
        comp="Microsoft Corporation", desc="Net Command", ofn="net.exe")
    add(SYS32 + r"\net.exe", "net use", cmd, f'"{cmd}"', comp="Microsoft Corporation", desc="Net Command", ofn="net.exe")
    add(SYS32 + r"\net.exe", "net start Spooler", cmd, f'"{cmd}"', usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation",
        desc="Net Command", ofn="net.exe", il="High")
    add(SYS32 + r"\reg.exe", r'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName', cmd, f'"{cmd}"',
        usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation", desc="Registry Console Tool", ofn="reg.exe", il="High")
    add(SYS32 + r"\reg.exe", r'reg query "HKCU\Software\HNC\Hwp\12.0" /s', cmd, f'"{cmd}"',
        comp="Microsoft Corporation", desc="Registry Console Tool", ofn="reg.exe")
    add(SYS32 + r"\schtasks.exe", "schtasks /query /fo LIST /tn \\Microsoft\\Office\\OfficeTelemetryAgentLogOn2016", cmd, f'"{cmd}"',
        usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation", desc="Task Scheduler Configuration Tool", ofn="schtasks.exe", il="High")
    add(SYS32 + r"\schtasks.exe", "schtasks /query", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="Task Scheduler Configuration Tool", ofn="schtasks.exe")
    add(SYS32 + r"\certutil.exe", "certutil -store my", cmd, f'"{cmd}"', usr=f"{DOMAIN}\\it.admin",
        comp="Microsoft Corporation", desc="CertUtil.exe", ofn="CertUtil.exe", il="High")
    add(SYS32 + r"\certutil.exe", "certutil -store -user my", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="CertUtil.exe", ofn="CertUtil.exe")
    add(SYS32 + r"\certutil.exe", f'certutil -hashfile "{H}\\Downloads\\7z2408-x64.msi" SHA256', cmd, f'"{cmd}"',
        comp="Microsoft Corporation", desc="CertUtil.exe", ofn="CertUtil.exe")
    add(SYS32 + r"\sc.exe", "sc query wuauserv", cmd, f'"{cmd}"', usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation",
        desc="Service Control Manager Configuration Tool", ofn="sc.exe", il="High")
    add(SYS32 + r"\tasklist.exe", "tasklist /fi \"imagename eq Hwp.exe\"", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="Lists the current running tasks", ofn="tasklist.exe")
    add(SYS32 + r"\nslookup.exe", "nslookup mail.example.com", cmd, f'"{cmd}"', comp="Microsoft Corporation",
        desc="nslookup", ofn="nslookup.exe")
    add(SYS32 + r"\robocopy.exe", rf'robocopy "{H}\Documents" "\\fs01.corp.example.com\backup\{u}" /MIR /R:1 /W:1 /LOG:"{H}\backup.log"',
        cmd, f'"{cmd}"', comp="Microsoft Corporation", desc="Microsoft Robocopy", ofn="robocopy.exe")
    add(SYS32 + r"\mstsc.exe", '"C:\\Windows\\system32\\mstsc.exe" /v:192.168.10.5', explorer, explorer,
        usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation", desc="Remote Desktop Connection", ofn="mstsc.exe")
    add(SYS32 + r"\control.exe", "control.exe printers", explorer, explorer, comp="Microsoft Corporation",
        desc="Windows Control Panel", ofn="CONTROL.EXE")
    add(SYS32 + r"\taskmgr.exe", '"C:\\Windows\\system32\\taskmgr.exe" /4', explorer, explorer,
        comp="Microsoft Corporation", desc="Task Manager", ofn="Taskmgr.exe", il="High")
    add(ps, f'"{ps}" ', explorer, explorer, usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation",
        desc="Windows PowerShell", ofn="PowerShell.EXE", il="High")
    add(ps, 'powershell.exe -NoProfile -Command "Get-Service -Name Spooler | Restart-Service"', cmd, f'"{cmd}"',
        usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation", desc="Windows PowerShell", ofn="PowerShell.EXE", il="High")
    add(ps, 'powershell.exe -Command "Get-ChildItem -Path D:\\공유\\영업 -Recurse | Measure-Object -Property Length -Sum"',
        cmd, f'"{cmd}"', usr=f"{DOMAIN}\\it.admin", comp="Microsoft Corporation", desc="Windows PowerShell", ofn="PowerShell.EXE", il="High")
    add(ps, 'powershell.exe -NoLogo -NonInteractive -Command "Get-PhysicalDisk | Select-Object FriendlyName,HealthStatus"',
        svch, "svchost.exe -k netsvcs -p -s Schedule", usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation",
        desc="Windows PowerShell", ofn="PowerShell.EXE", il="System")
    add(ps, f'"{ps}" -NoLogo -NonInteractive -ExecutionPolicy RemoteSigned -File "\\\\dc01.corp.example.com\\NETLOGON\\map_drives.ps1"',
        SYS32 + r"\gpscript.exe", "gpscript.exe /Logon", comp="Microsoft Corporation", desc="Windows PowerShell", ofn="PowerShell.EXE")
    add(SYS32 + r"\wbem\WmiPrvSE.exe", f"{SYS32}\\wbem\\wmiprvse.exe -secured -Embedding", svch, "svchost.exe -k DcomLaunch -p",
        usr="NT AUTHORITY\\NETWORK SERVICE", comp="Microsoft Corporation", desc="WMI Provider Host", ofn="Wmiprvse.exe", il="System")
    add(SYS32 + r"\consent.exe", "consent.exe 1044 498 000001A2B3C4D5E0", svch, "svchost.exe -k netsvcs -p -s Appinfo",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Consent UI for administrative applications", ofn="consent.exe", il="System")
    add(SYS32 + r"\backgroundTaskHost.exe", '"C:\\Windows\\system32\\backgroundTaskHost.exe" -ServerName:App.AppXmtcan0h2tfbfy7k9kn8hbxb6dmzz1zh0.mca',
        svch, "svchost.exe -k DcomLaunch -p", comp="Microsoft Corporation", desc="Background Task Host", ofn="backgroundTaskHost.exe", il="Low")
    add(SYS32 + r"\RuntimeBroker.exe", f"{SYS32}\\RuntimeBroker.exe -Embedding", svch, "svchost.exe -k DcomLaunch -p",
        comp="Microsoft Corporation", desc="Runtime Broker", ofn="RuntimeBroker.exe")
    add(SYS32 + r"\smartscreen.exe", f"{SYS32}\\smartscreen.exe -Embedding", svch, "svchost.exe -k DcomLaunch -p",
        comp="Microsoft Corporation", desc="Windows Defender SmartScreen", ofn="smartscreen.exe")
    add(SYS32 + r"\CompatTelRunner.exe", f"{SYS32}\\CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun",
        svch, "svchost.exe -k netsvcs -p -s Schedule", usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation",
        desc="Microsoft Compatibility Telemetry", ofn="CompatTelRunner.exe", il="System")
    add(SYS32 + r"\sppsvc.exe", f"{SYS32}\\sppsvc.exe", SYS32 + r"\services.exe", f"{SYS32}\\services.exe",
        usr="NT AUTHORITY\\NETWORK SERVICE", comp="Microsoft Corporation", desc="Microsoft Software Protection Platform Service",
        ofn="sppsvc.exe", il="System")
    add(SYS32 + r"\cleanmgr.exe", "cleanmgr.exe /autoclean /d C:", svch, "svchost.exe -k netsvcs -p -s Schedule",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Disk Space Cleanup Manager for Windows", ofn="CLEANMGR.EXE", il="System")
    add(SYS32 + r"\defrag.exe", f"{SYS32}\\defrag.exe -c -h -o -$", svch, "svchost.exe -k netsvcs -p -s Schedule",
        usr="NT AUTHORITY\\SYSTEM", comp="Microsoft Corporation", desc="Disk Defragmenter Module", ofn="Defrag.EXE", il="System")
    add(PF + r"\7-Zip\7zFM.exe", f'"{PF}\\7-Zip\\7zFM.exe" "{H}\\Downloads\\자료모음.zip"', explorer, explorer,
        comp="Igor Pavlov", desc="7-Zip File Manager", ofn="7zFM.exe")
    add(PF + r"\Bandizip\Bandizip.exe", f'"{PF}\\Bandizip\\Bandizip.exe" /extract_autodest "{H}\\Downloads\\사진_워크숍.zip"',
        explorer, explorer, comp="Bandisoft International Inc.", desc="Bandizip", ofn="Bandizip.exe")
    add(ad + r"\Local\Programs\Microsoft VS Code\Code.exe", f'"{ad}\\Local\\Programs\\Microsoft VS Code\\Code.exe" "D:\\work\\erp-api"',
        explorer, explorer, comp="Microsoft Corporation", desc="Visual Studio Code", ofn="electron.exe")
    add(PF + r"\Git\cmd\git.exe", "git pull origin main", PF + r"\Git\bin\bash.exe", f'"{PF}\\Git\\bin\\bash.exe" --login -i',
        comp="The Git Development Community", desc="Git for Windows", ofn="git.exe")
    add(PF + r"\nodejs\node.exe", "node.exe D:\\work\\erp-web\\node_modules\\vite\\bin\\vite.js", cmd, f'"{cmd}"',
        comp="Node.js", desc="Node.js JavaScript Runtime", ofn="node.exe")
    add(PF + r"\Python312\python.exe", "python.exe D:\\work\\report\\monthly_sales.py", cmd, f'"{cmd}"',
        comp="Python Software Foundation", desc="Python", ofn="python.exe")
    add(PF86 + r"\NAVER\Whale\Application\whale.exe", f'"{PF86}\\NAVER\\Whale\\Application\\whale.exe"', explorer, explorer,
        comp="NAVER Corp.", desc="Whale", ofn="whale.exe")
    add(PF86 + r"\INISAFE\INISAFECrossWeb\INISAFECrossWebEXSvc.exe", f'"{PF86}\\INISAFE\\INISAFECrossWeb\\INISAFECrossWebEXSvc.exe"',
        SYS32 + r"\services.exe", f"{SYS32}\\services.exe", usr="NT AUTHORITY\\SYSTEM", comp="Initech Co., Ltd.",
        desc="INISAFE CrossWeb EX Service", ofn="INISAFECrossWebEXSvc.exe", il="System")
    add(PF86 + r"\AhnLab\Safe Transaction\asdsvc.exe", f'"{PF86}\\AhnLab\\Safe Transaction\\asdsvc.exe"',
        SYS32 + r"\services.exe", f"{SYS32}\\services.exe", usr="NT AUTHORITY\\SYSTEM", comp="AhnLab, Inc.",
        desc="AhnLab Safe Transaction Service", ofn="asdsvc.exe", il="System")
    add(PF86 + r"\Wizvera\Veraport20\veraport.exe", f'"{PF86}\\Wizvera\\Veraport20\\veraport.exe" -startup', explorer, explorer,
        comp="Wizvera", desc="Veraport", ofn="veraport.exe")
    return L


def sysmon1(n):
    out = []
    for _ in range(n):
        u = R.choice(USERS + ADMINS)
        img, cl, par, pcl, usr, comp, desc, ofn, il = R.choice(procs(u))
        if "it.admin" in usr and u not in ADMINS:
            pass
        d = {"RuleName": "-", "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "Image": img, "FileVersion": f"{R.randint(1, 120)}.0.{R.randint(0, 9999)}.{R.randint(0, 99)}",
             "Description": desc, "Product": desc, "Company": comp, "OriginalFileName": ofn,
             "CommandLine": cl, "CurrentDirectory": rf"C:\Users\{u}" + "\\" if "AUTHORITY" not in usr else SYS32 + "\\",
             "User": usr, "LogonGuid": guid(), "LogonId": "0x" + hx(6).lower(), "TerminalSessionId": 1 if "AUTHORITY" not in usr else 0,
             "IntegrityLevel": il, "Hashes": f"SHA256={hx(64)},IMPHASH={hx(32)}",
             "ParentProcessGuid": guid(), "ParentProcessId": R.randint(500, 20000), "ParentImage": par,
             "ParentCommandLine": pcl or par, "ParentUser": usr}
        out.append({"win": {"EventID": 1, "Channel": "sysmon", "Data": d}})
    return out


def sec4688(n):
    out = []
    for _ in range(n):
        u = R.choice(USERS + ADMINS)
        img, cl, par, _pcl, usr, *_ = R.choice(procs(u))
        dom, _, name = usr.partition("\\")
        d = {"SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-" + str(R.randint(1100, 1300)),
             "SubjectUserName": name if dom == DOMAIN else R.choice(WS) + "$", "SubjectDomainName": DOMAIN,
             "SubjectLogonId": "0x" + hx(6).lower(), "NewProcessId": "0x" + hx(4).lower(), "NewProcessName": img,
             "TokenElevationType": R.choice(["%%1936", "%%1938"]), "ProcessId": "0x" + hx(3).lower(),
             "CommandLine": cl, "TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-",
             "TargetLogonId": "0x0", "ParentProcessName": par, "MandatoryLabel": "S-1-16-8192"}
        out.append({"win": {"EventID": 4688, "Channel": "security", "Provider": "Microsoft-Windows-Security-Auditing", "Data": d}})
    return out


# =============================================================================== Sysmon 3/7/11/12/13/22
NET_APPS = [
    (PF + r"\Google\Chrome\Application\chrome.exe", 443, ["www.example.com", "mail.example.com", "clients2.google.test", "news.naver.test", "www.daum.test"]),
    (PF86 + r"\Microsoft\Edge\Application\msedge.exe", 443, ["intranet.example.com", "login.microsoftonline.test", "www.bing.test"]),
    (PF + r"\Microsoft Office\root\Office16\OUTLOOK.EXE", 443, ["outlook.office365.test", "mail.example.com"]),
    (PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", 443, ["talk.kakao.test", "dn-m.talk.kakao.test"]),
    (SYS32 + r"\svchost.exe", 443, ["ctldl.windowsupdate.test", "settings-win.data.microsoft.test", "fe3cr.delivery.mp.microsoft.test"]),
    (SYS32 + r"\svchost.exe", 80, ["ctldl.windowsupdate.test", "crl.microsoft.test"]),
    (PF + r"\AhnLab\V3Lite40\V3LiteUp.exe", 443, ["update.ahnlab.test", "v3lite.update.ahnlab.test"]),
    (PF + r"\ESTsoft\ALYac\AYCUpdate.exe", 443, ["update.alyac.test"]),
    (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", 443, ["wdcp.microsoft.test", "definitionupdates.microsoft.test"]),
    (PF86 + r"\HNC\Office 2022\HncUpdate\HncUpdate.exe", 443, ["update.hancom.test"]),
    (r"C:\Users\kim.minsu\AppData\Local\Microsoft\Teams\current\Teams.exe", 443, ["teams.microsoft.test", "teams.events.data.microsoft.test"]),
    (r"C:\Users\lee.jiyoung\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 443, ["onedrive.live.test", "skyapi.live.test"]),
    (r"C:\Users\park.sungho\AppData\Roaming\Zoom\bin\Zoom.exe", 443, ["zoom.example.com", "us04web.zoom.test"]),
    (PF + r"\Java\jre-1.8\bin\javaw.exe", 8443, ["erp.corp.example.com"]),
]


def sysmon3(n):
    out = []
    for _ in range(n):
        lanmode = R.random() < 0.3
        if lanmode:
            img, port, host = R.choice([
                (SYS32 + r"\svchost.exe", 53, "dc01.corp.example.com"),
                ("System", 445, "fs01.corp.example.com"),
                (SYS32 + r"\lsass.exe", 88, "dc01.corp.example.com"),
                (SYS32 + r"\svchost.exe", 389, "dc01.corp.example.com"),
                (r"C:\Windows\CCM\CcmExec.exe", 443, "sccm01.corp.example.com"),
                (PF + r"\Java\jre-1.8\bin\javaw.exe", 1433, "db01.corp.example.com"),
                (SYS32 + r"\spoolsv.exe", 9100, "printer-3f.corp.example.com"),
            ])
            dip = R.choice(SERVER_LAN)
        else:
            img, port, hosts = R.choice(NET_APPS)
            host = R.choice(hosts)
            dip = R.choice(INET)
        u = R.choice(USERS)
        d = {"RuleName": "-", "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "Image": img, "User": "NT AUTHORITY\\SYSTEM" if "svchost" in img or img == "System" else f"{DOMAIN}\\{u}",
             "Protocol": "udp" if port == 53 else "tcp", "Initiated": "true", "SourceIsIpv6": "false",
             "SourceIp": R.choice(LAN), "SourceHostname": R.choice(WS) + ".corp.example.com",
             "SourcePort": R.randint(49152, 65535), "SourcePortName": "-", "DestinationIsIpv6": "false",
             "DestinationIp": dip, "DestinationHostname": host, "DestinationPort": port,
             "DestinationPortName": {443: "https", 80: "http", 53: "domain", 445: "microsoft-ds", 88: "kerberos", 389: "ldap"}.get(port, "-")}
        out.append({"win": {"EventID": 3, "Channel": "sysmon", "Data": d}})
    return out


IMAGE_LOADS = [
    (PF + r"\Microsoft Office\root\Office16\WINWORD.EXE", [SYS32 + r"\ntdll.dll", SYS32 + r"\kernel32.dll", SYS32 + r"\ole32.dll",
                                                           PF + r"\Common Files\Microsoft Shared\VBA\VBA7.1\VBE7.DLL",
                                                           SYS32 + r"\riched20.dll", PF + r"\Microsoft Office\root\Office16\mso.dll"]),
    (PF + r"\Microsoft Office\root\Office16\EXCEL.EXE", [SYS32 + r"\oleaut32.dll", PF + r"\Microsoft Office\root\Office16\mso20win32client.dll", SYS32 + r"\winhttp.dll"]),
    (PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", [PF86 + r"\HNC\Office 2022\HOffice120\Bin\HwpApp.dll", PF86 + r"\HNC\Office 2022\HOffice120\Bin\HncBase.dll", SYS32 + r"\gdiplus.dll"]),
    (SYS32 + r"\WindowsPowerShell\v1.0\powershell.exe", [r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll",
                                                        r"C:\Windows\assembly\NativeImages_v4.0.30319_64\System.Manageme2#\abc\System.Management.Automation.ni.dll",
                                                        SYS32 + r"\amsi.dll"]),
    (PF + r"\Google\Chrome\Application\chrome.exe", [PF + r"\Google\Chrome\Application\131.0.6778.86\chrome.dll", SYS32 + r"\dwrite.dll", SYS32 + r"\winhttp.dll"]),
    (PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", [PF86 + r"\Kakao\KakaoTalk\libcef.dll", SYS32 + r"\crypt32.dll"]),
    (SYS32 + r"\svchost.exe", [SYS32 + r"\wuaueng.dll", SYS32 + r"\bcrypt.dll", SYS32 + r"\taskschd.dll", SYS32 + r"\samlib.dll"]),
    (PF + r"\AhnLab\V3Lite40\V3LSvc.exe", [PF + r"\AhnLab\V3Lite40\V3LEng.dll", SYS32 + r"\wintrust.dll"]),
    (r"C:\Windows\explorer.exe", [SYS32 + r"\shell32.dll", SYS32 + r"\windows.storage.dll", SYS32 + r"\dbghelp.dll"]),
]


def sysmon7(n):
    out = []
    for _ in range(n):
        img, dlls = R.choice(IMAGE_LOADS)
        dll = R.choice(dlls)
        ms = dll.lower().startswith(r"c:\windows") or "microsoft" in dll.lower()
        sig = "Microsoft Windows" if dll.lower().startswith(r"c:\windows") else (
            "Microsoft Corporation" if ms else "Hancom Inc." if "HNC" in dll else "Kakao Corp." if "Kakao" in dll
            else "AhnLab, Inc." if "AhnLab" in dll else "Google LLC")
        d = {"RuleName": "-", "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "Image": img, "ImageLoaded": dll, "FileVersion": "10.0.19041.1", "Description": os.path.basename(dll.replace("\\", "/")),
             "Product": "Microsoft® Windows® Operating System" if ms else sig, "Company": sig,
             "OriginalFileName": os.path.basename(dll.replace("\\", "/")), "Hashes": f"SHA256={hx(64)}",
             "Signed": "true", "Signature": sig, "SignatureStatus": "Valid", "User": f"{DOMAIN}\\{R.choice(USERS)}"}
        out.append({"win": {"EventID": 7, "Channel": "sysmon", "Data": d}})
    return out


def sysmon11(n):
    out = []
    for _ in range(n):
        u = R.choice(USERS)
        H = user_home(u)
        img, tf = R.choice([
            (PF + r"\Google\Chrome\Application\chrome.exe", rf"{H}\Downloads\{R.choice(['견적서_최종.hwp', 'invoice_8812.pdf', '회사소개서.pptx', 'photo_0412.jpg', 'Setup_Zoom.msi'])}"),
            (PF + r"\Google\Chrome\Application\chrome.exe", rf"{H}\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_0{hx(5).lower()}"),
            (PF86 + r"\Microsoft\Edge\Application\msedge.exe", rf"{H}\Downloads\세금계산서_202611.pdf"),
            (PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", rf"{H}\Documents\회의록_1203.hwp"),
            (PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", rf"{H}\AppData\Local\Temp\Hnc\BinData\EMB0000{R.randint(1000, 9999)}.bmp"),
            (PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", rf"{H}\AppData\Roaming\HNC\Office\Recent\견적서_2026Q4.hwp.lnk"),
            (PF + r"\Microsoft Office\root\Office16\EXCEL.EXE", rf"{H}\Documents\~$매출현황_11월.xlsx"),
            (PF + r"\Microsoft Office\root\Office16\WINWORD.EXE", rf"{H}\AppData\Roaming\Microsoft\Word\계약서_초안((Autorecovery)).asd"),
            (PF + r"\Microsoft Office\root\Office16\OUTLOOK.EXE", rf"{H}\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\8F2KQ1ZD\첨부_견적.pdf"),
            (PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", rf"{H}\Documents\카카오톡 받은 파일\사진_{R.randint(1000, 9999)}.jpg"),
            (PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", rf"{H}\Documents\카카오톡 받은 파일\자료_{R.randint(10, 99)}.xlsx"),
            (rf"{H}\AppData\Local\Microsoft\OneDrive\OneDrive.exe", rf"{H}\OneDrive - 회사\공유문서\주간보고.xlsx"),
            (SYS32 + r"\svchost.exe", rf"C:\Windows\SoftwareDistribution\Download\{hx(32).lower()}\Windows10.0-KB50{R.randint(10000, 99999)}-x64.cab"),
            (PF + r"\AhnLab\V3Lite40\V3LiteUp.exe", PF + rf"\AhnLab\V3Lite40\Update\v3l_{R.randint(100000, 999999)}.upd"),
            (PF + r"\ESTsoft\ALYac\AYCUpdate.exe", PF + rf"\ESTsoft\ALYac\Engine\ayeng_{R.randint(100, 999)}.dat"),
            (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\tmp.log"),
            (SYS32 + r"\msiexec.exe", PF + r"\7-Zip\7z.dll"),
            (SYS32 + r"\msiexec.exe", r"C:\Windows\Installer" + "\\" + hx(6).lower() + ".msi"),
            (r"C:\Windows\explorer.exe", rf"{H}\Desktop\새 폴더\메모.txt"),
            (r"C:\Windows\explorer.exe", rf"{H}\AppData\Roaming\Microsoft\Windows\Recent\거래처목록.lnk"),
            (SYS32 + r"\WindowsPowerShell\v1.0\powershell.exe", rf"{H}\AppData\Local\Temp\__PSScriptPolicyTest_{hx(8).lower()}.{hx(3).lower()}.ps1"),
            (SYS32 + r"\WindowsPowerShell\v1.0\powershell.exe", rf"C:\Users\it.admin\Documents\WindowsPowerShell\Transcripts\PowerShell_transcript.{R.choice(WS)}.{hx(8).lower()}.txt"),
            (SYS32 + r"\spoolsv.exe", rf"C:\Windows\System32\spool\PRINTERS\FP0000{R.randint(1, 99)}.SPL"),
        ])
        d = {"RuleName": "-", "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "Image": img, "TargetFilename": tf, "CreationUtcTime": utc(), "User": f"{DOMAIN}\\{u}"}
        out.append({"win": {"EventID": 11, "Channel": "sysmon", "Data": d}})
    return out


def sysmon12_13(n):
    out = []
    for _ in range(n):
        u_sid = "S-1-5-21-1004336348-1177238915-682003330-" + str(R.randint(1100, 1300))
        eid, et, img, obj, det = R.choice([
            (13, "SetValue", PF + r"\Google\Chrome\Application\chrome.exe", rf"HKU\{u_sid}\Software\Google\Chrome\BLBeacon\version", "131.0.6778.86"),
            (13, "SetValue", PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", rf"HKU\{u_sid}\Software\HNC\Hwp\12.0\HwpFrame_KOR\RecentFile\file0", r"C:\Users\kim.minsu\Documents\견적서_2026Q4.hwp"),
            (13, "SetValue", PF + r"\Microsoft Office\root\Office16\EXCEL.EXE", rf"HKU\{u_sid}\Software\Microsoft\Office\16.0\Excel\File MRU\Item 1", r"[F00000000][T01DB4AF1][O00000000]*C:\Users\lee.jiyoung\Documents\매출현황_11월.xlsx"),
            (13, "SetValue", SYS32 + r"\svchost.exe", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\LastOnlineScanTimeForAppCategory\{" + hx(8) + "}", "DWORD (0x00000001)"),
            (13, "SetValue", SYS32 + r"\svchost.exe", r"HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\\" + u_sid + r"\\Device\HarddiskVolume3\Windows\explorer.exe", "Binary Data"),
            (13, "SetValue", r"C:\Windows\explorer.exe", rf"HKU\{u_sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.hwp\MRUListEx", "Binary Data"),
            (13, "SetValue", r"C:\Windows\explorer.exe", rf"HKU\{u_sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\Count\HRZR_PGYFRFFVBA", "Binary Data"),
            (13, "SetValue", PF + r"\AhnLab\V3Lite40\V3LSvc.exe", r"HKLM\SOFTWARE\AhnLab\V3Lite4\EngineVersion", "2026.12.04.01"),
            (13, "SetValue", PF + r"\ESTsoft\ALYac\AYCAgent.exe", r"HKLM\SOFTWARE\ESTsoft\ALYac\Update\LastUpdate", "2026-12-04 09:10:00"),
            (13, "SetValue", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\AVSignatureVersion", "1.421.392.0"),
            (13, "SetValue", SYS32 + r"\msiexec.exe", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{23170F69-40C1-2702-2408-000001000000}\DisplayName", "7-Zip 24.08 (x64 edition)"),
            (13, "SetValue", PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", rf"HKU\{u_sid}\Software\Kakao\KakaoTalk\WindowPos", "DWORD (0x00000200)"),
            (13, "SetValue", rf"C:\Users\lee.jiyoung\AppData\Local\Microsoft\OneDrive\OneDrive.exe", rf"HKU\{u_sid}\Software\Microsoft\OneDrive\Accounts\Business1\LastSignInTime", "DWORD (0x6750a1c2)"),
            (13, "SetValue", SYS32 + r"\svchost.exe", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{" + hx(8) + r"}\DhcpIPAddress", "192.168.10.42"),
            (13, "SetValue", PF + r"\Microsoft Office\root\Office16\WINWORD.EXE", rf"HKU\{u_sid}\Software\Microsoft\Office\16.0\Common\Roaming\Identities\Default\LastUsed", "QWORD (0x01db4af1-0x5e2c0000)"),
            (12, "CreateKey", PF + r"\Microsoft Office\root\Office16\EXCEL.EXE", rf"HKU\{u_sid}\Software\Microsoft\Office\16.0\Excel\Resiliency\DocumentRecovery", ""),
            (12, "CreateKey", SYS32 + r"\msiexec.exe", r"HKLM\SOFTWARE\Classes\Installer\Products\96F071321C0420725584000010000000", ""),
            (12, "DeleteKey", SYS32 + r"\svchost.exe", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", ""),
            (12, "CreateKey", PF86 + r"\HNC\Office 2022\HOffice120\Bin\Hwp.exe", rf"HKU\{u_sid}\Software\HNC\Hwp\12.0\HwpFrame_KOR\Option", ""),
        ])
        d = {"RuleName": "-", "EventType": et, "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "Image": img, "TargetObject": obj, "User": f"{DOMAIN}\\{R.choice(USERS)}"}
        if eid == 13:
            d["Details"] = det
        out.append({"win": {"EventID": eid, "Channel": "sysmon", "Data": d}})
    return out


def sysmon22(n):
    out = []
    names = ["www.example.com", "mail.example.com", "intranet.example.com", "erp.corp.example.com", "fs01.corp.example.com",
             "dc01.corp.example.com", "ctldl.windowsupdate.test", "settings-win.data.microsoft.test", "outlook.office365.test",
             "talk.kakao.test", "dn-m.talk.kakao.test", "update.ahnlab.test", "update.alyac.test", "update.hancom.test",
             "teams.microsoft.test", "onedrive.live.test", "us04web.zoom.test", "news.naver.test", "www.daum.test",
             "clients2.google.test", "wdcp.microsoft.test", "crl.microsoft.test", "ocsp.digicert.test", "fonts.gstatic.test",
             "shop.example.com", "cdn.example.com", "api.example.com", "wpad.corp.example.com", "_ldap._tcp.dc._msdcs.corp.example.com"]
    imgs = [PF + r"\Google\Chrome\Application\chrome.exe", PF86 + r"\Microsoft\Edge\Application\msedge.exe",
            SYS32 + r"\svchost.exe", PF86 + r"\Kakao\KakaoTalk\KakaoTalk.exe", PF + r"\Microsoft Office\root\Office16\OUTLOOK.EXE",
            PF + r"\AhnLab\V3Lite40\V3LiteUp.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"]
    for _ in range(n):
        q = R.choice(names)
        d = {"RuleName": "-", "UtcTime": utc(), "ProcessGuid": guid(), "ProcessId": R.randint(1000, 30000),
             "QueryName": q, "QueryStatus": "0",
             "QueryResults": f"::ffff:{R.choice(SERVER_LAN if 'corp' in q else INET)};",
             "Image": R.choice(imgs), "User": f"{DOMAIN}\\{R.choice(USERS)}"}
        out.append({"win": {"EventID": 22, "Channel": "sysmon", "Data": d}})
    return out


# =============================================================================== Security
def security(n_logon):
    out = []
    sec = {"Channel": "security", "Provider": "Microsoft-Windows-Security-Auditing"}
    for _ in range(n_logon):
        u = R.choice(USERS + ADMINS)
        lt = R.choice([2, 3, 3, 3, 7, 10, 11, 5])
        if lt == 5:
            name, dom, ip, proc, pkg, lp = "SYSTEM", "NT AUTHORITY", "-", SYS32 + r"\services.exe", "Negotiate", "Advapi  "
        elif lt == 3:
            name, dom, ip, proc, pkg, lp = u, DOMAIN, R.choice(LAN), "-", "Kerberos", "Kerberos"
        elif lt == 10:
            name, dom, ip, proc, pkg, lp = R.choice(ADMINS), DOMAIN, R.choice(LAN[:5]), SYS32 + r"\svchost.exe", "Negotiate", "User32 "
        else:
            name, dom, ip, proc, pkg, lp = u, DOMAIN, "127.0.0.1", SYS32 + r"\svchost.exe", "Negotiate", "User32 "
        d = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": R.choice(WS) + "$", "SubjectDomainName": DOMAIN,
             "SubjectLogonId": "0x3e7", "TargetUserSid": "S-1-5-21-1004336348-1177238915-682003330-" + str(R.randint(1100, 1300)),
             "TargetUserName": name, "TargetDomainName": dom, "TargetLogonId": "0x" + hx(6).lower(), "LogonType": str(lt),
             "LogonProcessName": lp, "AuthenticationPackageName": pkg, "WorkstationName": R.choice(WS),
             "LogonGuid": guid(), "TransmittedServices": "-", "LmPackageName": "-", "KeyLength": "0",
             "ProcessId": "0x" + hx(3).lower(), "ProcessName": proc, "IpAddress": ip, "IpPort": str(R.randint(49152, 65535)) if ip != "-" else "-",
             "ImpersonationLevel": "%%1833", "ElevatedToken": "%%1843" if name in ADMINS else "%%1842"}
        out.append({"win": {"EventID": 4624, **sec, "Data": d}})
        if R.random() < 0.5:
            out.append({"win": {"EventID": 4634, **sec, "Data": {"TargetUserSid": d["TargetUserSid"], "TargetUserName": name,
                                                                   "TargetDomainName": dom, "TargetLogonId": d["TargetLogonId"], "LogonType": str(lt)}}})
        if name in ADMINS or name == "SYSTEM":
            out.append({"win": {"EventID": 4672, **sec, "Data": {
                "SubjectUserSid": d["TargetUserSid"], "SubjectUserName": name, "SubjectDomainName": dom,
                "SubjectLogonId": d["TargetLogonId"],
                "PrivilegeList": "SeSecurityPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeRestorePrivilege\n\t\t\tSeTakeOwnershipPrivilege\n\t\t\tSeDebugPrivilege\n\t\t\tSeSystemEnvironmentPrivilege\n\t\t\tSeLoadDriverPrivilege\n\t\t\tSeImpersonatePrivilege"}}})
    # 비밀번호 오타 몇 건
    for u in R.sample(USERS, 4):
        out.append({"win": {"EventID": 4625, **sec, "Data": {
            "SubjectUserSid": "S-1-5-18", "SubjectUserName": R.choice(WS) + "$", "SubjectDomainName": DOMAIN,
            "TargetUserName": u, "TargetDomainName": DOMAIN, "Status": "0xc000006d", "FailureReason": "%%2313",
            "SubStatus": "0xc000006a", "LogonType": "2", "LogonProcessName": "User32 ", "AuthenticationPackageName": "Negotiate",
            "WorkstationName": R.choice(WS), "ProcessName": SYS32 + r"\svchost.exe", "IpAddress": "127.0.0.1", "IpPort": "0"}}})
    # 정상 서비스 설치 (4697 / 7045)
    for name, path, acct in [
        ("AhnLab V3 Lite Service", f'"{PF}\\AhnLab\\V3Lite40\\V3LSvc.exe"', "LocalSystem"),
        ("ALYac Update Service", f'"{PF}\\ESTsoft\\ALYac\\AYCUpdSrv.exe"', "LocalSystem"),
        ("Google Chrome Elevation Service (GoogleChromeElevationService)", f'"{PF}\\Google\\Chrome\\Application\\131.0.6778.86\\elevation_service.exe"', "LocalSystem"),
        ("Microsoft Edge Update Service (edgeupdate)", f'"{PF86}\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe" /svc', "LocalSystem"),
        ("Adobe Acrobat Update Service", f'"{PF86}\\Common Files\\Adobe\\ARM\\1.0\\armsvc.exe"', "LocalSystem"),
        ("Zoom Sharing Service", f'"{PF}\\Zoom\\bin\\CptService.exe" -user_path "C:\\Users\\park.sungho\\AppData\\Roaming\\Zoom"', "LocalSystem"),
        ("Hancom Update Service", f'"{PF86}\\HNC\\Office 2022\\HncUpdate\\HncUpdateService.exe"', "LocalSystem"),
        ("Microsoft Defender Antivirus Network Inspection Service", r'"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\NisSrv.exe"', "NT AUTHORITY\\LocalService"),
        ("SMS Agent Host", r"C:\Windows\CCM\CcmExec.exe", "LocalSystem"),
        ("INISAFE CrossWeb EX Service", f'"{PF86}\\INISAFE\\INISAFECrossWeb\\INISAFECrossWebEXSvc.exe"', "LocalSystem"),
    ]:
        out.append({"win": {"EventID": 4697, **sec, "Data": {
            "SubjectUserSid": "S-1-5-18", "SubjectUserName": R.choice(WS) + "$", "SubjectDomainName": DOMAIN,
            "SubjectLogonId": "0x3e7", "ServiceName": name, "ServiceFileName": path, "ServiceType": "0x10",
            "ServiceStartType": "2", "ServiceAccount": acct}}})
        out.append({"win": {"EventID": 7045, "Channel": "system", "Provider": "Service Control Manager", "Data": {
            "ServiceName": name, "ImagePath": path, "ServiceType": "user mode service", "StartType": "auto start",
            "AccountName": acct}}})
    for svc, st in [("Windows Update", "running"), ("Print Spooler", "stopped"), ("Print Spooler", "running"),
                    ("Background Intelligent Transfer Service", "running"), ("Windows Modules Installer", "stopped")]:
        out.append({"win": {"EventID": 7036, "Channel": "system", "Provider": "Service Control Manager",
                            "Data": {"param1": svc, "param2": st}}})
    # 정상 예약 작업 등록 (4698)
    tasks = [
        (r"\GoogleSystem\GoogleUpdater\GoogleUpdaterTaskSystem131.0.6778.86{" + hx(8) + "}", f"{PF86}\\Google\\GoogleUpdater\\131.0.6778.86\\updater.exe", "--wake --system"),
        (r"\MicrosoftEdgeUpdateTaskMachineUA", f"{PF86}\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", "/ua /installsource scheduler"),
        (r"\Adobe Acrobat Update Task", f"{PF86}\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", ""),
        (r"\Microsoft\Office\Office Automatic Updates 2.0", f"{PF}\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe", "/frequentupdate SCHEDULEDTASK displaylevel=False"),
        (r"\HNC\HncUpdate", f"{PF86}\\HNC\\Office 2022\\HncUpdate\\HncUpdate.exe", "/silent"),
        (r"\AhnLab\V3Lite Update", f"{PF}\\AhnLab\\V3Lite40\\V3LiteUp.exe", "/auto"),
        (r"\ESTsoft\ALYac\AYCUpdate", f"{PF}\\ESTsoft\\ALYac\\AYCUpdate.exe", "/silent /schedule"),
        (r"\OneDrive Standalone Update Task-S-1-5-21-1004336348-1177238915-682003330-1104", r"C:\Users\lee.jiyoung\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe", ""),
        (r"\ZoomUpdateTaskUser-S-1-5-21-1004336348-1177238915-682003330-1107", r"C:\Users\park.sungho\AppData\Roaming\Zoom\bin\Zoom.exe", "/update"),
    ]
    for tn, cmd, args in tasks:
        xml = ('<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
               f"<RegistrationInfo><URI>{tn}</URI></RegistrationInfo><Triggers><CalendarTrigger><StartBoundary>2026-12-04T09:30:00</StartBoundary>"
               "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>"
               "<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>"
               f"<Actions Context=\"Author\"><Exec><Command>{cmd}</Command>" + (f"<Arguments>{args}</Arguments>" if args else "")
               + "</Exec></Actions></Task>")
        out.append({"win": {"EventID": 4698, **sec, "Data": {
            "SubjectUserSid": "S-1-5-18", "SubjectUserName": R.choice(WS) + "$", "SubjectDomainName": DOMAIN,
            "SubjectLogonId": "0x3e7", "TaskName": tn, "TaskContent": xml}}})
        out.append({"win": {"EventID": 106, "Channel": "taskscheduler", "Provider": "Microsoft-Windows-TaskScheduler",
                            "Data": {"TaskName": tn, "UserContext": "NT AUTHORITY\\System"}}})
        out.append({"win": {"EventID": 200, "Channel": "taskscheduler", "Provider": "Microsoft-Windows-TaskScheduler",
                            "Data": {"TaskName": tn, "ActionName": cmd, "TaskInstanceId": guid()}}})
        out.append({"win": {"EventID": 201, "Channel": "taskscheduler", "Provider": "Microsoft-Windows-TaskScheduler",
                            "Data": {"TaskName": tn, "ActionName": cmd, "TaskInstanceId": guid(), "ResultCode": "0"}}})
    # 신규 입사자 계정 생성 (드묾)
    for nu in ("shin.hayoon", "intern01"):
        out.append({"win": {"EventID": 4720, **sec, "Data": {
            "TargetUserName": nu, "TargetDomainName": DOMAIN,
            "TargetSid": "S-1-5-21-1004336348-1177238915-682003330-" + str(R.randint(1300, 1400)),
            "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-500", "SubjectUserName": "it.admin",
            "SubjectDomainName": DOMAIN, "SubjectLogonId": "0x" + hx(6).lower(), "SamAccountName": nu,
            "DisplayName": "%%1793", "UserPrincipalName": f"{nu}@corp.example.com", "HomeDirectory": "%%1793",
            "UserAccountControl": "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084", "PrimaryGroupId": "513"}}})
    # Defender 정상 동작
    for eid, data in [
        (1000, {"Scan Type": "Antimalware", "Scan Parameters": "Quick Scan", "Domain": "NT AUTHORITY", "User": "SYSTEM"}),
        (1001, {"Scan Type": "Antimalware", "Scan Parameters": "Quick Scan", "Scan Time Hours": "0", "Scan Time Minutes": "3"}),
        (2000, {"Current security intelligence Version": "1.421.392.0", "Previous security intelligence Version": "1.421.380.0",
                "Update Type": "Delta", "Update Source": "Microsoft Update Server"}),
        (2010, {"Current security intelligence Version": "1.421.392.0", "Dynamic Signature Type": "Cloud"}),
        (5007, {"Old Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\SignatureUpdateLastAttempted = 0x1db4a00",
                "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\SignatureUpdateLastAttempted = 0x1db4af1"}),
    ]:
        for _ in range(3):
            out.append({"win": {"EventID": eid, "Channel": "defender", "Provider": "Microsoft-Windows-Windows Defender", "Data": dict(data)}})
    # BITS / DNS client / WMI 정상
    for _ in range(8):
        out.append({"win": {"EventID": 59, "Channel": "bits", "Provider": "Microsoft-Windows-Bits-Client", "Data": {
            "transferId": guid(), "name": R.choice(["Microsoft Edge Update", "Chrome Component Updater", "Microsoft Outlook Offline Address Book"]),
            "Id": guid(), "url": R.choice(["http://msedge.b.tlu.dl.delivery.mp.microsoft.test/filestreamingservice/files/abc", "https://update.googleapis.test/service/update2",
                                            "https://outlook.office365.test/OAB/abc/oab.xml"]), "peer": "", "fileTime": "2026-12-04T01:00:00Z", "fileLength": "1048576", "bytesTotal": "1048576"}}})
    return out


# =============================================================================== PowerShell 4104
PS_BLOCKS = [
    "Get-Service -Name Spooler | Restart-Service",
    "Get-ChildItem -Path 'D:\\공유\\영업' -Recurse -Filter *.hwp | Measure-Object",
    "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
    "Get-EventLog -LogName System -Newest 20 -EntryType Error",
    "Get-WinEvent -LogName Application -MaxEvents 50 | Where-Object { $_.LevelDisplayName -eq 'Error' }",
    "Get-NetIPConfiguration",
    "Test-NetConnection -ComputerName fs01.corp.example.com -Port 445",
    "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free",
    "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5",
    "Get-Printer | Where-Object PrinterStatus -ne 'Normal'",
    "Get-MpComputerStatus | Select-Object AntivirusSignatureLastUpdated,RealTimeProtectionEnabled",
    "Update-MpSignature",
    "Start-MpScan -ScanType QuickScan",
    "Get-LocalUser | Select-Object Name,Enabled,LastLogon",
    "Get-ADUser -Filter \"Department -eq '영업'\" -Properties Mail | Select-Object Name,Mail",
    "Set-Location C:\\Users\\it.admin\\Documents",
    "prompt",
    "$global:?",
    "Import-Module PSReadLine",
    "Set-PSReadLineOption -PredictionSource History -EditMode Windows",
    "Import-Module -Name SmbShare",
    "Get-SmbShare | Where-Object Name -notlike '*$'",
    "Get-ScheduledTask -TaskPath '\\HNC\\' | Get-ScheduledTaskInfo",
    "Restart-Service -Name W32Time; w32tm /resync",
    "Get-CimInstance -ClassName Win32_LogicalDisk -Filter \"DriveType=3\" | Select-Object DeviceID,@{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}}",
    "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime",
    "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Select-Object DisplayName,DisplayVersion",
    "$files = Get-ChildItem \\\\fs01.corp.example.com\\backup -Directory\nforeach ($f in $files) { '{0} {1}' -f $f.Name, $f.LastWriteTime }",
    "Copy-Item -Path 'C:\\Reports\\월간보고.xlsx' -Destination '\\\\fs01.corp.example.com\\공유\\경영지원\\' -Force",
    "Compress-Archive -Path D:\\work\\report\\out\\* -DestinationPath D:\\work\\report\\report_202611.zip -Force",
    "Get-Content C:\\Windows\\Logs\\CBS\\CBS.log -Tail 50",
    "Write-Host '백업 완료' -ForegroundColor Green",
    "Configuration WebServerBaseline {\n    Import-DscResource -ModuleName PSDesiredStateConfiguration\n    Node 'web01' {\n        WindowsFeature IIS { Ensure = 'Present'; Name = 'Web-Server' }\n        Service W3SVC { Name = 'W3SVC'; State = 'Running'; StartupType = 'Automatic' }\n    }\n}",
    "param([string]$ComputerName = $env:COMPUTERNAME)\n$os = Get-CimInstance Win32_OperatingSystem -ComputerName $ComputerName\n[pscustomobject]@{ Name = $ComputerName; Uptime = (Get-Date) - $os.LastBootUpTime }",
    "# Copyright (c) Microsoft Corporation. All rights reserved.\nfunction Get-WindowsUpdateLog {\n    [CmdletBinding()]\n    param([string]$LogPath = \"$env:USERPROFILE\\Desktop\\WindowsUpdate.log\")\n    Write-Verbose \"Merging ETL files\"\n}",
    "@{\n    GUID = 'e4e0bda1-0703-44a5-b70d-8fe704cd0643'\n    Author = 'Microsoft Corporation'\n    ModuleVersion = '2.0.0.0'\n    PowerShellVersion = '3.0'\n    FunctionsToExport = @('Get-ScheduledTask','Register-ScheduledTask')\n}",
    "Set-StrictMode -Version 1\n$script:PSReadLineVersion = '2.0.0'",
    "{ Set-StrictMode -Version 1; $_.PSStandardMembers.DefaultDisplayPropertySet.ReferencedPropertyNames }",
    "$ErrorActionPreference = 'Stop'\n$log = 'C:\\Scripts\\logs\\disk_' + (Get-Date -Format yyyyMMdd) + '.txt'\nGet-Volume | Out-File $log",
    "Get-NetFirewallProfile | Select-Object Name,Enabled",
    "Get-Command -Module Microsoft.PowerShell.Management",
    "Get-Help Get-ChildItem -Examples",
    "Invoke-Command -ComputerName fs01.corp.example.com -ScriptBlock { Get-Service LanmanServer }",
    "Enter-PSSession -ComputerName web01.corp.example.com",
    "Install-Module -Name ImportExcel -Scope CurrentUser",
    "Import-Excel -Path 'D:\\work\\report\\매출현황_11월.xlsx' | Group-Object 지점 | Select-Object Name,Count",
    "Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus,ProtectionStatus",
    "Clear-RecycleBin -DriveLetter C -Force",
    "Get-AppxPackage -Name *Teams* | Select-Object Name,Version",
    "New-Item -ItemType Directory -Path D:\\work\\report\\out -Force | Out-Null",
    "Rename-Computer -NewName PC-SALES05 -Restart:$false",
    "Get-WmiObject -Class Win32_Product -Filter \"Name like '%Hancom%'\" | Select-Object Name,Version",
    "Get-Acl \\\\fs01.corp.example.com\\공유\\인사 | Format-List",
]


def ps4104(n):
    out = []
    for i in range(n):
        txt = PS_BLOCKS[i % len(PS_BLOCKS)]
        d = {"MessageNumber": "1", "MessageTotal": "1", "ScriptBlockText": txt,
             "ScriptBlockId": guid()[1:-1].lower(),
             "Path": R.choice(["", "", r"C:\Scripts\disk_report.ps1", r"C:\Program Files\WindowsPowerShell\Modules\PSReadLine\2.0.0\PSReadLine.psm1",
                               r"C:\Windows\system32\WindowsPowerShell\v1.0\Modules\ScheduledTasks\ScheduledTasks.psd1"])}
        out.append({"win": {"EventID": 4104, "Channel": "powershell", "Provider": "Microsoft-Windows-PowerShell", "Data": d}})
    return out


# =============================================================================== Linux syslog
MONTH = "Dec"


def ts():
    return f"{MONTH} {R.randint(1, 4):>2} {R.randint(9, 18):02d}:{R.randint(0, 59):02d}:{R.randint(0, 59):02d}"


LHOSTS = ["web01", "web02", "db01", "mail01", "nas01", "dev01"]
LUSERS = ["deploy", "ubuntu", "kim.minsu", "jenkins", "backup", "admin"]


def linux(n):
    out = []
    gens = []

    def g(fn, w=1):
        gens.extend([fn] * w)

    def pid():
        return R.randint(300, 65000)

    g(lambda h: f"{ts()} {h} sshd[{pid()}]: Accepted publickey for {R.choice(LUSERS)} from {R.choice(LAN)} port {R.randint(40000, 65000)} ssh2: ED25519 SHA256:{hx(43)}", 4)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: Accepted password for {R.choice(LUSERS)} from {R.choice(LAN)} port {R.randint(40000, 65000)} ssh2", 2)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: pam_unix(sshd:session): session opened for user {R.choice(LUSERS)}(uid={R.randint(1000, 1010)}) by (uid=0)", 3)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: pam_unix(sshd:session): session closed for user {R.choice(LUSERS)}", 3)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: Received disconnect from {R.choice(LAN)} port {R.randint(40000, 65000)}:11: disconnected by user", 2)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: Disconnected from user {R.choice(LUSERS)} {R.choice(LAN)} port {R.randint(40000, 65000)}", 2)
    g(lambda h: f"{ts()} {h} sshd[{pid()}]: Server listening on 0.0.0.0 port 22.")
    g(lambda h: f"{ts()} {h} systemd-logind[{pid()}]: New session {R.randint(10, 999)} of user {R.choice(LUSERS)}.", 2)
    g(lambda h: f"{ts()} {h} systemd-logind[{pid()}]: Removed session {R.randint(10, 999)}.", 2)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)", 3)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)", 2)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: (backup) CMD (/usr/local/bin/backup.sh >> /var/log/backup.log 2>&1)", 2)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: (www-data) CMD (php /var/www/html/wp-cron.php > /dev/null 2>&1)", 2)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", 2)
    g(lambda h: f"{ts()} {h} CRON[{pid()}]: pam_unix(cron:session): session closed for user root", 2)
    g(lambda h: f"{ts()} {h} systemd[1]: Started Session {R.randint(10, 999)} of User {R.choice(LUSERS)}.", 2)
    g(lambda h: f"{ts()} {h} systemd[1]: Starting Daily apt download activities...")
    g(lambda h: f"{ts()} {h} systemd[1]: apt-daily.service: Deactivated successfully.")
    g(lambda h: f"{ts()} {h} systemd[1]: Finished Daily apt upgrade and clean activities.")
    g(lambda h: f"{ts()} {h} systemd[1]: Starting Rotate log files...")
    g(lambda h: f"{ts()} {h} systemd[1]: logrotate.service: Deactivated successfully.")
    g(lambda h: f"{ts()} {h} systemd[1]: Started A high performance web server and a reverse proxy server.")
    g(lambda h: f"{ts()} {h} systemd[1]: Reloading The nginx HTTP and reverse proxy server...")
    g(lambda h: f"{ts()} {h} systemd[1]: Started Docker Application Container Engine.")
    g(lambda h: f"{ts()} {h} systemd[1]: Starting Cleanup of Temporary Directories...")
    g(lambda h: f"{ts()} {h} systemd[1]: Started Certbot.")
    g(lambda h: f"{ts()} {h} systemd[1]: phpsessionclean.service: Deactivated successfully.")
    g(lambda h: f"{ts()} {h} systemd[1]: Started Daily Cleanup of Temporary Directories.")
    for c in ["/usr/bin/apt update", "/usr/bin/apt upgrade -y", "/usr/bin/systemctl restart nginx", "/usr/bin/systemctl status nginx",
              "/usr/bin/systemctl reload php8.1-fpm", "/usr/bin/tail -f /var/log/nginx/error.log", "/usr/bin/journalctl -u nginx --since today",
              "/usr/bin/docker compose pull", "/usr/bin/docker compose up -d", "/usr/bin/docker ps", "/usr/bin/df -h",
              "/usr/sbin/ufw status verbose", "/usr/bin/certbot renew --quiet", "/usr/bin/vim /etc/nginx/sites-available/default",
              "/usr/sbin/nginx -t", "/usr/bin/du -sh /var/log", "/usr/bin/cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak",
              "/usr/bin/mysqldump --single-transaction erp", "/usr/bin/rsync -a /var/www/ /backup/www/", "/usr/bin/apt install -y htop",
              "/usr/bin/less /var/log/syslog", "/usr/bin/free -m", "/usr/sbin/service postfix restart", "/usr/bin/crontab -l -u backup"]:
        g(lambda h, c=c: f"{ts()} {h} sudo[{pid()}]:   {R.choice(['deploy', 'admin', 'ubuntu'])} : TTY=pts/{R.randint(0, 3)} ; PWD=/home/deploy ; USER=root ; COMMAND={c}")
    g(lambda h: f"{ts()} {h} sudo[{pid()}]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)", 3)
    g(lambda h: f"{ts()} {h} sudo[{pid()}]: pam_unix(sudo:session): session closed for user root", 3)
    g(lambda h: f"{ts()} {h} postfix/smtpd[{pid()}]: connect from mail01.corp.example.com[192.168.10.6]")
    g(lambda h: f"{ts()} {h} postfix/smtpd[{pid()}]: {hx(10)}: client=mail01.corp.example.com[192.168.10.6]")
    g(lambda h: f"{ts()} {h} postfix/qmgr[{pid()}]: {hx(10)}: from=<noreply@example.com>, size={R.randint(1000, 90000)}, nrcpt=1 (queue active)", 2)
    g(lambda h: f"{ts()} {h} postfix/smtp[{pid()}]: {hx(10)}: to=<{R.choice(['sales', 'cs', 'kim.minsu'])}@example.com>, relay=mx.example.com[203.0.113.25]:25, delay=0.8, dsn=2.0.0, status=sent (250 2.0.0 OK)", 2)
    g(lambda h: f"{ts()} {h} postfix/cleanup[{pid()}]: {hx(10)}: message-id=<{hx(12).lower()}@example.com>")
    g(lambda h: f"{ts()} {h} dockerd[{pid()}]: time=\"2026-12-04T10:{R.randint(10, 59)}:00.000000000+09:00\" level=info msg=\"Container {hx(12).lower()} health status: healthy\"", 2)
    g(lambda h: f"{ts()} {h} dockerd[{pid()}]: time=\"2026-12-04T10:{R.randint(10, 59)}:00.000000000+09:00\" level=info msg=\"Loading containers: done.\"")
    g(lambda h: f"{ts()} {h} containerd[{pid()}]: time=\"2026-12-04T10:00:00+09:00\" level=info msg=\"shim disconnected\" id={hx(64).lower()}")
    g(lambda h: f"{ts()} {h} kernel: [{R.randint(1000, 99999)}.{R.randint(100000, 999999)}] docker0: port 1(veth{hx(7).lower()}) entered forwarding state")
    g(lambda h: f"{ts()} {h} kernel: [{R.randint(1000, 99999)}.{R.randint(100000, 999999)}] EXT4-fs (sda1): re-mounted. Opts: errors=remount-ro")
    g(lambda h: f"{ts()} {h} logrotate[{pid()}]: ALERT exited abnormally with [1]" if False else f"{ts()} {h} logrotate[{pid()}]: rotating log /var/log/nginx/access.log, log->rotateCount is 14")
    g(lambda h: f"{ts()} {h} rsyslogd[{pid()}]: [origin software=\"rsyslogd\" swVersion=\"8.2112.0\"] rsyslogd was HUPed")
    g(lambda h: f"{ts()} {h} chronyd[{pid()}]: Selected source 192.168.10.5 (ntp.corp.example.com)")
    g(lambda h: f"{ts()} {h} systemd-resolved[{pid()}]: Using degraded feature set UDP instead of UDP+EDNS0 for DNS server 192.168.10.5.")
    g(lambda h: f"{ts()} {h} nginx[{pid()}]: nginx: the configuration file /etc/nginx/nginx.conf syntax is ok")
    g(lambda h: f"{ts()} {h} php-fpm8.1[{pid()}]: [NOTICE] fpm is running, pid {pid()}")
    g(lambda h: f"{ts()} {h} mysqld[{pid()}]: 2026-12-04T01:00:00.000000Z 0 [System] [MY-010931] [Server] /usr/sbin/mysqld: ready for connections.")
    g(lambda h: f"{ts()} {h} snapd[{pid()}]: storehelpers.go:769: cannot refresh: snap has no updates available: \"core20\"")
    g(lambda h: f"{ts()} {h} packagekitd[{pid()}]: daemon quit")
    g(lambda h: f"{ts()} {h} smbd[{pid()}]: [2026/12/04 10:00:00.000000,  0] ../../source3/smbd/server.c:1741(main)")
    g(lambda h: f"{ts()} {h} dhclient[{pid()}]: DHCPACK of 192.168.10.{R.randint(20, 80)} from 192.168.10.1")
    out = [{"syslog": R.choice(gens)(R.choice(LHOSTS))} for _ in range(n)]
    # 계정 관련 정상 관리 작업 (업무 시간, 관리자)
    extra = [
        f"Dec  3 10:12:01 web01 useradd[{pid()}]: new group: name=intern01, GID=1005",
        f"Dec  3 10:12:01 web01 useradd[{pid()}]: new user: name=intern01, UID=1005, GID=1005, home=/home/intern01, shell=/bin/bash, from=/dev/pts/0",
        f"Dec  3 10:12:09 web01 passwd[{pid()}]: pam_unix(passwd:chauthtok): password changed for intern01",
        f"Dec  3 10:13:30 web01 sudo[{pid()}]:    admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash intern01",
        f"Dec  3 10:14:00 web01 usermod[{pid()}]: add 'deploy' to group 'docker'",
        f"Dec  3 10:14:00 web01 usermod[{pid()}]: add 'deploy' to shadow group 'docker'",
        f"Dec  3 10:15:00 dev01 groupadd[{pid()}]: new group: name=devteam, GID=1100",
        f"Dec  4 09:01:12 web01 sshd[{pid()}]: Failed password for deploy from 192.168.10.33 port 51234 ssh2",
        f"Dec  4 09:01:20 web01 sshd[{pid()}]: Accepted password for deploy from 192.168.10.33 port 51236 ssh2",
        f"Dec  4 11:20:00 db01 sudo[{pid()}]:   deploy : 1 incorrect password attempt ; TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart mysql",
        f"Dec  4 11:20:08 db01 sudo[{pid()}]:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart mysql",
        f"Dec  4 13:00:00 web01 su[{pid()}]: (to root) admin on pts/0",
        f"Dec  4 13:00:00 web01 su[{pid()}]: pam_unix(su-l:session): session opened for user root(uid=0) by admin(uid=1001)",
        "<86>1 2026-12-04T10:00:00.000+09:00 web02 sshd 2211 - - Accepted publickey for deploy from 192.168.10.21 port 50022 ssh2: ED25519 SHA256:abc",
        "<30>1 2026-12-04T10:05:00.000+09:00 web02 systemd 1 - - Started nginx.service - A high performance web server.",
    ]
    out += [{"syslog": x} for x in extra]
    return out


# =============================================================================== 웹 접근 로그
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Whale/3.28.266.14 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S921N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S921N; KAKAOTALK 10.8.1) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
BOTS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; Yeti/1.1; +http://naver.me/spd)",
    "Mozilla/5.0 (compatible; Daum/4.1; +http://cs.daum.net/faq/15/4118.html?faqId=28966)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.0.0 Safari/537.36",
]
KO_WORDS = ["회의실 예약", "견적 문의", "배송 조회", "채용 공고", "제품 사용법", "환불", "공지사항", "이벤트 당첨자", "A/S 접수", "오시는 길"]


def web(n):
    gens = []

    def g(fn, w=1):
        gens.extend([fn] * w)

    g(lambda: ("GET", "/", 200, "-"), 6)
    g(lambda: ("GET", "/index.php", 200, "-"), 2)
    g(lambda: ("GET", f"/bbs/board.php?bo_table={R.choice(['free', 'notice', 'qa', 'gallery'])}&wr_id={R.randint(1, 900)}", 200, "https://www.example.com/"), 6)
    g(lambda: ("GET", f"/bbs/board.php?bo_table={R.choice(['free', 'notice', 'qa'])}&page={R.randint(1, 30)}", 200, "https://www.example.com/"), 3)
    g(lambda: ("GET", f"/bbs/search.php?sfl=wr_subject%7C%7Cwr_content&stx={quote(R.choice(KO_WORDS))}&sop=and", 200, "https://www.example.com/"), 3)
    g(lambda: ("GET", f"/bbs/board.php?bo_table=qa&sca={quote('제품문의')}&sfl=wr_subject&stx={quote(R.choice(KO_WORDS))}", 200, "-"), 2)
    g(lambda: ("GET", "/bbs/login.php?url=%2Fbbs%2Fwrite.php%3Fbo_table%3Dqa", 200, "https://www.example.com/bbs/board.php?bo_table=qa"))
    g(lambda: ("POST", "/bbs/login_check.php", 302, "https://www.example.com/bbs/login.php"))
    g(lambda: ("GET", "/bbs/write.php?bo_table=qa", 200, "https://www.example.com/bbs/board.php?bo_table=qa"))
    g(lambda: ("POST", "/bbs/write_update.php", 302, "https://www.example.com/bbs/write.php?bo_table=qa"))
    g(lambda: ("GET", f"/bbs/view_image.php?bo_table=gallery&fn={hx(16).lower()}.jpg", 200, "-"))
    g(lambda: ("GET", f"/data/file/gallery/{hx(20).lower()}.jpg", 200, "https://www.example.com/bbs/board.php?bo_table=gallery"), 3)
    g(lambda: ("GET", f"/data/editor/2612/{hx(16).lower()}_{hx(8).lower()}.png", 200, "-"))
    g(lambda: ("GET", "/theme/basic/css/default.css?ver=171222", 200, "https://www.example.com/"), 3)
    g(lambda: ("GET", "/js/jquery-1.12.4.min.js?ver=171222", 200, "https://www.example.com/"), 2)
    g(lambda: ("GET", "/js/common.js?ver=171222", 200, "https://www.example.com/"))
    g(lambda: ("GET", "/plugin/sns/sns.js", 200, "https://www.example.com/"))
    g(lambda: ("GET", "/bbs/new.php", 200, "-"))
    g(lambda: ("GET", "/bbs/faq.php", 200, "-"))
    g(lambda: ("GET", "/bbs/content.php?co_id=company", 200, "-"))
    g(lambda: ("GET", "/bbs/content.php?co_id=privacy", 200, "-"))
    g(lambda: ("GET", "/shop/item.php?it_id=" + str(R.randint(1600000000, 1700000000)), 200, "https://shop.example.com/shop/list.php?ca_id=10"), 3)
    g(lambda: ("GET", "/shop/list.php?ca_id=10" + R.choice(["", "&sort=it_price&sortodr=asc", "&page=2"]), 200, "-"), 2)
    g(lambda: ("POST", "/shop/cartupdate.php", 302, "https://shop.example.com/shop/item.php"))
    g(lambda: ("GET", "/shop/orderform.php", 200, "https://shop.example.com/shop/cart.php"))
    # WordPress
    g(lambda: ("GET", f"/{R.choice(['2026/11/', '2026/12/'])}{quote(R.choice(['연말-휴무-안내', '신제품-출시', 'company-news', '채용-안내']))}/", 200, "https://www.example.com/"), 4)
    g(lambda: ("GET", "/wp-content/themes/twentytwentyfour/style.css?ver=1.2", 200, "https://www.example.com/"), 3)
    g(lambda: ("GET", "/wp-content/uploads/2026/12/banner-" + str(R.randint(1, 9)) + ".jpg", 200, "https://www.example.com/"), 3)
    g(lambda: ("GET", "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", 200, "https://www.example.com/"), 2)
    g(lambda: ("GET", "/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.9.8", 200, "https://www.example.com/contact/"))
    g(lambda: ("GET", "/wp-json/wp/v2/posts?per_page=10&page=1", 200, "-"))
    g(lambda: ("GET", "/?s=" + quote(R.choice(KO_WORDS)).replace("%20", "+"), 200, "https://www.example.com/"), 2)
    g(lambda: ("GET", "/category/notice/", 200, "-"))
    g(lambda: ("GET", "/contact/", 200, "-"))
    g(lambda: ("POST", "/wp-json/contact-form-7/v1/contact-forms/12/feedback", 200, "https://www.example.com/contact/"))
    g(lambda: ("POST", "/wp-admin/admin-ajax.php", 200, "https://www.example.com/wp-admin/post.php?post=" + str(R.randint(100, 400)) + "&action=edit"))
    g(lambda: ("GET", "/wp-admin/edit.php", 200, "https://www.example.com/wp-admin/"))
    g(lambda: ("GET", "/wp-cron.php?doing_wp_cron=1733270400.1234560000", 200, "-"))
    g(lambda: ("GET", "/feed/", 200, "-"))
    # API / 정적
    g(lambda: ("GET", f"/api/v1/products?page={R.randint(1, 10)}&size=20&sort=createdAt,desc", 200, "-"), 3)
    g(lambda: ("GET", f"/api/v1/orders/{R.randint(10000, 99999)}", 200, "-"), 2)
    g(lambda: ("POST", "/api/v1/auth/login", 200, "https://app.example.com/login"))
    g(lambda: ("POST", "/api/v1/orders", 201, "https://app.example.com/cart"))
    g(lambda: ("PUT", f"/api/v1/users/{R.randint(100, 999)}/profile", 200, "https://app.example.com/mypage"))
    g(lambda: ("DELETE", f"/api/v1/cart/items/{R.randint(1, 999)}", 204, "https://app.example.com/cart"))
    g(lambda: ("GET", f"/api/v1/search?q={quote(R.choice(KO_WORDS))}&lang=ko", 200, "-"), 2)
    g(lambda: ("GET", "/api/health", 200, "-"), 2)
    g(lambda: ("GET", f"/static/js/main.{hx(8).lower()}.js", 200, "https://app.example.com/"), 2)
    g(lambda: ("GET", f"/static/css/main.{hx(8).lower()}.css", 200, "https://app.example.com/"))
    g(lambda: ("GET", "/images/logo.png", 200, "https://www.example.com/"), 2)
    g(lambda: ("GET", "/images/logo.png", 304, "https://www.example.com/"))
    g(lambda: ("GET", "/fonts/NanumGothic.woff2", 200, "https://www.example.com/theme/basic/css/default.css"))
    g(lambda: ("GET", "/favicon.ico", 404, "-"), 2)
    g(lambda: ("GET", "/favicon.ico", 200, "-"))
    g(lambda: ("GET", "/apple-touch-icon.png", 404, "-"))
    g(lambda: ("GET", "/robots.txt", 200, "-"), 2)
    g(lambda: ("GET", "/sitemap.xml", 200, "-"))
    g(lambda: ("GET", "/ads.txt", 404, "-"))
    g(lambda: ("GET", "/.well-known/acme-challenge/" + hx(43), 200, "-"))
    g(lambda: ("GET", "/download/" + quote("제품카탈로그_2026.pdf"), 200, "https://www.example.com/bbs/board.php?bo_table=notice&wr_id=12"))
    g(lambda: ("HEAD", "/", 200, "-"))
    g(lambda: ("OPTIONS", "/api/v1/products", 204, "https://app.example.com/"))
    g(lambda: ("GET", "/oldpage.html", 301, "-"))
    g(lambda: ("GET", "/notexist-page", 404, "https://www.example.com/"))
    out = []
    for _ in range(n):
        m, p, s, ref = R.choice(gens)()
        bot = R.random() < 0.15
        ua = R.choice(BOTS) if bot else R.choice(UAS)
        if p.startswith("/api/") and R.random() < 0.3:
            ua = R.choice(["okhttp/4.12.0", "Dart/3.5 (dart:io)", "axios/1.7.7"])
        if p == "/api/health":
            ua = "kube-probe/1.30" if R.random() < 0.5 else "ELB-HealthChecker/2.0"
        ip = R.choice(CLIENTS)
        user = "-"
        size = R.randint(200, 90000) if s == 200 else 0 if s in (204, 304) else R.randint(150, 600)
        t = f"0{R.randint(1, 4)}/Dec/2026:{R.randint(0, 23):02d}:{R.randint(0, 59):02d}:{R.randint(0, 59):02d} +0900"
        out.append({"web": f'{ip} - {user} [{t}] "{m} {p} HTTP/1.1" {s} {size} "{ref}" "{ua}"'})
    return out


# =============================================================================== 방화벽
def firewall(n):
    out = []
    for _ in range(n):
        k = R.random()
        if k < 0.35:  # UFW 인바운드 차단 (인터넷 배경 소음)
            dpt, proto = R.choice([(23, "TCP"), (3389, "TCP"), (445, "TCP"), (8080, "TCP"), (5060, "UDP"), (1900, "UDP"), (123, "UDP"), (3306, "TCP")])
            line = (f"{ts()} {R.choice(LHOSTS)} kernel: [{R.randint(1000, 999999)}.{R.randint(100000, 999999)}] [UFW BLOCK] IN=eth0 OUT= "
                    f"MAC=52:54:00:{hx(2).lower()}:{hx(2).lower()}:{hx(2).lower()}:fe:ff:ff:ff:ff:ff:08:00 SRC={R.choice(INET)} DST=192.168.10.{R.randint(5, 7)} "
                    f"LEN=44 TOS=0x00 PREC=0x00 TTL={R.randint(40, 250)} ID={R.randint(1, 65535)} PROTO={proto} SPT={R.randint(1024, 65535)} DPT={dpt}"
                    + (" WINDOW=1024 RES=0x00 SYN URGP=0" if proto == "TCP" else " LEN=24"))
        elif k < 0.5:  # UFW 허용 로그
            dpt = R.choice([22, 80, 443, 443, 443])
            src = R.choice(LAN) if dpt == 22 else R.choice(CLIENTS)
            line = (f"{ts()} {R.choice(LHOSTS)} kernel: [{R.randint(1000, 999999)}.{R.randint(100000, 999999)}] [UFW ALLOW] IN=eth0 OUT= "
                    f"MAC=52:54:00:aa:bb:cc:52:54:00:dd:ee:ff:08:00 SRC={src} DST=192.168.10.5 LEN=60 TOS=0x00 PREC=0x00 TTL=63 "
                    f"ID={R.randint(1, 65535)} DF PROTO=TCP SPT={R.randint(1024, 65535)} DPT={dpt} WINDOW=64240 RES=0x00 SYN URGP=0")
        elif k < 0.55:  # UFW 멀티캐스트/브로드캐스트 차단 (LAN 소음)
            line = (f"{ts()} {R.choice(LHOSTS)} kernel: [{R.randint(1000, 999999)}.{R.randint(100000, 999999)}] [UFW BLOCK] IN=eth0 OUT= "
                    f"MAC=01:00:5e:00:00:fb:{hx(2).lower()}:11:22:33:44:55:08:00 SRC={R.choice(LAN)} DST=224.0.0.251 LEN=73 TOS=0x00 "
                    "PREC=0x00 TTL=255 ID=0 DF PROTO=UDP SPT=5353 DPT=5353 LEN=53")
        else:  # Windows pfirewall.log
            act = "ALLOW" if R.random() < 0.85 else "DROP"
            proto = "UDP" if R.random() < 0.25 else "TCP"
            if act == "ALLOW":
                dst, dpt = (R.choice(SERVER_LAN), 53) if proto == "UDP" else R.choice([(R.choice(INET), 443), (R.choice(INET), 80), (R.choice(SERVER_LAN), 445), (R.choice(SERVER_LAN), 8443)])
                src, path = R.choice(LAN), "SEND"
            else:
                src, dst, dpt, path = R.choice(LAN), R.choice(LAN), R.choice([137, 138, 1900, 5355]), "RECEIVE"
                proto = "UDP"
            line = (f"2026-12-0{R.randint(1, 4)} {R.randint(9, 18):02d}:{R.randint(0, 59):02d}:{R.randint(0, 59):02d} {act} {proto} "
                    f"{src} {dst} {R.randint(49152, 65535)} {dpt} 0 - - - - - - - {path}")
        out.append({"fw": line})
    return out


# =============================================================================== 메인
def build():
    files = {
        "windows_sysmon.yml": sysmon1(520) + sysmon3(160) + sysmon7(90) + sysmon11(140) + sysmon12_13(130) + sysmon22(130),
        "windows_security.yml": sec4688(220) + security(170),
        "windows_powershell.yml": ps4104(150),
        "linux_syslog.yml": linux(380),
        "web_access.yml": web(430),
        "firewall.yml": firewall(200),
    }
    return files


HEADER = ("# 자동 생성 파일 (tools/gen_benign.py, seed {seed}). 직접 고치지 말고 생성기를 고친 뒤 다시 실행하세요.\n"
          "# 합성된 정상 이벤트 {n}건 - 자세한 설명은 README.md\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="파일을 쓰지 않고 파싱만 확인")
    a = ap.parse_args()
    sys.path.insert(0, ROOT)
    from tools.sigma_build import make_event  # noqa: E402

    files = build()
    bad = 0
    total = 0
    for name, evs in files.items():
        for i, spec in enumerate(evs):
            if make_event(spec) is None:
                bad += 1
                print(f"파싱 실패: {name}#{i + 1}: {spec}")
        total += len(evs)
        print(f"{name}: {len(evs)}건")
    print(f"합계 {total}건, 파싱 실패 {bad}건")
    if bad:
        sys.exit(1)
    if a.check:
        return
    os.makedirs(OUT, exist_ok=True)
    for name, evs in files.items():
        with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(HEADER.format(seed=SEED, n=len(evs)))
            yaml.safe_dump(evs, f, allow_unicode=True, sort_keys=False, width=100000, default_flow_style=None)


if __name__ == "__main__":
    main()
