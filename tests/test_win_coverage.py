"""Windows 수집 범위 검사.

rules/sigma 의 Windows 규칙(product: windows)이 요구하는 (채널, EventID) 를 규칙 파일에서 직접 뽑아,
수집기 기본값 DEFAULT_WIN_CHANNELS 가 모두 읽는지 확인한다. 새 규칙이 새 채널·ID 를 쓰면 이 테스트가 실패하고
어떤 규칙이 무엇을 필요로 하는지 알려 준다. 또 새로 수집하는 채널의 예시 이벤트가 실제로 규칙을 울리는지 본다.
"""
import ast
import glob
import os
import sys
import unittest
import xml.etree.ElementTree as ET
from collections import defaultdict

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels import sigma  # noqa: E402
from sels.collectors import (DEFAULT_WIN_CHANNELS, WIN_XPATH_CHUNK, build_ps_script,  # noqa: E402
                                 resolve_win_channels)
from sels.parsers import parse_winevent  # noqa: E402
from sels.sigma import SigmaEngine  # noqa: E402

RULES_DIR = os.path.join(ROOT, "rules", "sigma")

# 확장 전 기본값 (비교 기준). 이것으로는 Windows 규칙 1058개 중 354개가 울릴 수 없었다.
OLD_WIN_CHANNELS = {
    "Security": [4624, 4625, 4688, 4697, 4698, 4720, 4728, 4732, 4740, 4756, 1102],
    "System": [7045, 104],
    "Microsoft-Windows-Sysmon/Operational": [1],
    "Microsoft-Windows-PowerShell/Operational": [4104],
}

SYSMON = "microsoft-windows-sysmon/operational"
POWERSHELL = "microsoft-windows-powershell/operational"


def _event_ids(detection) -> set:
    """detection 안의 EventID 값만 모은다 (다른 숫자 필드는 무시)."""
    out = set()

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if str(k).split("|")[0] == "EventID":
                    for i in (v if isinstance(v, list) else [v]):
                        try:
                            out.add(int(i))
                        except (TypeError, ValueError):
                            pass
                else:
                    walk(v)
        elif isinstance(x, list):
            for i in x:
                walk(i)

    walk({k: v for k, v in (detection or {}).items() if k != "condition"})
    return out


def _channels_for_service(svc: str) -> list:
    return [ch for ch, s in sigma.CHANNEL_SERVICE.items() if s == svc] or [svc]


def rule_needs(doc: dict) -> list:
    """규칙 하나가 울리려면 필요한 대안 목록 [(채널 소문자, {EventID} 또는 {'*'})]. 하나만 수집돼도 된다."""
    ls = doc.get("logsource") or {}
    cat, svc = ls.get("category"), ls.get("service")
    eids = _event_ids(doc.get("detection"))
    if cat:
        if cat == "process_creation":  # Sysmon 1 또는 Security 4688
            return [(SYSMON, {1}), ("security", {4688})]
        if cat == "ps_script":
            return [(POWERSHELL, {4104})]
        if cat == "ps_module":
            return [(POWERSHELL, {4103})]
        ids = {i for i, cs in sigma.SYSMON_CATEGORY.items() if cat in cs}
        return [(SYSMON, (ids & eids) or ids)]
    if svc:
        return [(ch, eids or {"*"}) for ch in _channels_for_service(svc)]
    return []


def windows_rules():
    for f in sorted(glob.glob(os.path.join(RULES_DIR, "**", "*.yml"), recursive=True)):
        try:
            with open(f, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(doc, dict) and (doc.get("logsource") or {}).get("product") == "windows":
            yield f, doc


def uncollectable(channels: dict) -> list:
    have = {k.lower(): set(v) for k, v in channels.items()}
    bad = []
    for f, doc in windows_rules():
        ok = False
        for ch, ids in rule_needs(doc):
            got = have.get(ch, set())
            if ids == {"*"}:
                ok = ok or bool(got)  # 서비스 전체를 보는 규칙: 그 채널을 읽기만 하면 됨
            elif ids & got:
                ok = True
        if not ok:
            bad.append((os.path.relpath(f, ROOT), rule_needs(doc)))
    return bad


def required_ids() -> dict:
    req = defaultdict(set)
    for _f, doc in windows_rules():
        for ch, ids in rule_needs(doc):
            if ids != {"*"} and not (ch == "security" and ids == {4688}):
                req[ch] |= ids
    return req


class TestCoverage(unittest.TestCase):
    def test_old_default_missed_many_rules(self):
        self.assertGreater(len(uncollectable(OLD_WIN_CHANNELS)), 300)

    def test_every_windows_rule_collectable(self):
        bad = uncollectable(DEFAULT_WIN_CHANNELS)
        msg = "\n".join(f"{f}: {need}" for f, need in bad[:30])
        self.assertEqual(bad, [], f"수집하지 않는 채널/EventID 를 쓰는 규칙 {len(bad)}개:\n{msg}")

    def test_every_required_id_collected(self):
        # 대안이 있어 위 테스트를 통과하더라도, 규칙이 보는 ID 는 하나도 빠짐없이 읽는다
        have = {k.lower(): set(v) for k, v in DEFAULT_WIN_CHANNELS.items()}
        missing = {ch: sorted(ids - have.get(ch, set())) for ch, ids in required_ids().items()
                   if ids - have.get(ch, set())}
        self.assertEqual(missing, {})

    def test_channels_known_to_sigma_mapping(self):
        for ch in DEFAULT_WIN_CHANNELS:
            self.assertIn(ch.lower(), sigma.CHANNEL_SERVICE, ch)

    def test_agent_copy_matches_server(self):
        with open(os.path.join(ROOT, "agent", "sels_agent.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        agent = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DEFAULT_WIN_CHANNELS" for t in node.targets):
                agent = ast.literal_eval(node.value)
        self.assertEqual(agent, DEFAULT_WIN_CHANNELS)


class TestCollectorScript(unittest.TestCase):
    def test_xpath_chunks_small_enough(self):
        # Windows 는 EventID 가 20여 개를 넘는 XPath 를 '잘못된 쿼리'로 거부한다 (실측: 23개 통과, 30개 실패)
        script = build_ps_script(DEFAULT_WIN_CHANNELS, {})
        import json
        spec = json.loads(script.split("@'\n", 1)[1].split("\n'@", 1)[0])
        self.assertEqual({c["name"] for c in spec}, set(DEFAULT_WIN_CHANNELS))
        for c in spec:
            flat = [i for ch in c["chunks"] for i in ch]
            self.assertEqual(flat, DEFAULT_WIN_CHANNELS[c["name"]])
            self.assertTrue(all(0 < len(ch) <= WIN_XPATH_CHUNK for ch in c["chunks"]))
            self.assertEqual(c["last"], -1)
        self.assertGreater(len([c for c in spec if c["name"] == "Security"][0]["chunks"]), 1)

    def test_resolve_channels(self):
        self.assertEqual(resolve_win_channels(None), DEFAULT_WIN_CHANNELS)
        self.assertEqual(resolve_win_channels("default"), DEFAULT_WIN_CHANNELS)
        # 예전 설정처럼 이름 목록이면 기본 ID 를 쓴다 (대소문자 무시), 모르는 채널은 뺀다
        r = resolve_win_channels(["security", "Microsoft-Windows-Sysmon/Operational", "Nope/Operational"])
        self.assertEqual(r["security"], DEFAULT_WIN_CHANNELS["Security"])
        self.assertIn(10, r["Microsoft-Windows-Sysmon/Operational"])
        self.assertNotIn("Nope/Operational", r)
        self.assertEqual(resolve_win_channels({"System": ["7045"]}), {"System": [7045]})


class TestSysmonConfig(unittest.TestCase):
    def test_config_valid_and_covers_collected_ids(self):
        path = os.path.join(ROOT, "tools", "sysmon", "sels-sysmon.xml")
        root = ET.parse(path).getroot()
        self.assertEqual(root.tag, "Sysmon")
        conds = {e.get("condition") for e in root.iter() if e.get("condition")}
        # 오래된 Sysmon 에도 있는 조건만 쓴다
        self.assertLessEqual(conds, {"is", "is any", "contains", "contains any", "begin with", "end with"})
        filters = {}
        for g in root.iter("RuleGroup"):
            for ev in g:
                filters.setdefault(ev.tag, []).append(ev.get("onmatch"))
        # 수집하는 Sysmon ID 마다 무언가 기록하는 필터가 있어야 함 (exclude 이거나 include 에 조건이 있음)
        tag_of = {1: "ProcessCreate", 3: "NetworkConnect", 6: "DriverLoad", 7: "ImageLoad", 8: "CreateRemoteThread",
                  10: "ProcessAccess", 11: "FileCreate", 12: "RegistryEvent", 13: "RegistryEvent",
                  14: "RegistryEvent", 15: "FileCreateStreamHash", 17: "PipeEvent", 18: "PipeEvent",
                  19: "WmiEvent", 20: "WmiEvent", 21: "WmiEvent", 22: "DnsQuery", 23: "FileDelete",
                  25: "ProcessTampering", 26: "FileDeleteDetected"}
        for eid in DEFAULT_WIN_CHANNELS["Microsoft-Windows-Sysmon/Operational"]:
            if eid == 23:  # 23(삭제 파일 보관)은 디스크 때문에 끄고 26 으로 받음
                continue
            self.assertIn(tag_of[eid], filters, eid)
        # lsass 접근은 꼭 기록
        with open(path, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("\\lsass.exe</TargetImage>", txt)


def rec(channel, eid, **data):
    return parse_winevent({"Channel": channel, "Id": eid, "Provider": "p", "Data": data, "Msg": "", "Host": "PC01"})


class TestNewEventsFire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.eng = SigmaEngine([RULES_DIR], min_level="informational")
        cls.eng.load()
        cls.files = {r.rule_id: os.path.basename(r.file) for r in cls.eng.rules}

    def fired(self, ev):
        return {self.files[a.rule_id] for a in self.eng.process(ev)}

    def test_defender_asr_block(self):
        ev = rec("Microsoft-Windows-Windows Defender/Operational", 1121,
                 ID="9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2", Path="C:\\x\\mimi.exe")
        self.assertIn("winevt-def-asr-lsass-block.yml", self.fired(ev))

    def test_task_scheduler_action(self):
        ev = rec("Microsoft-Windows-TaskScheduler/Operational", 201,
                 TaskName="\\Updater", ActionName="C:\\Windows\\System32\\mshta.exe")
        self.assertIn("winevt-tasksched-action-script-host.yml", self.fired(ev))

    def test_rdp_from_public_ip_userdata(self):
        # 1149 는 값이 UserData 아래 Param1~3 으로 온다 (수집 스크립트가 Data 로 펼쳐 줌)
        ev = rec("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149,
                 Param1="admin", Param2="", Param3="203.0.113.50")
        self.assertEqual(ev.src_ip, "203.0.113.50")
        self.assertEqual(ev.user, "admin")
        self.assertIn("winevt-rdp-auth-from-public-ip.yml", self.fired(ev))
        quiet = rec("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149,
                    Param1="admin", Param3="192.168.0.10")
        self.assertNotIn("winevt-rdp-auth-from-public-ip.yml", self.fired(quiet))

    def test_ad_adminsdholder(self):
        ev = rec("Security", 5136, ObjectDN="CN=AdminSDHolder,CN=System,DC=corp,DC=local",
                 AttributeLDAPDisplayName="nTSecurityDescriptor", OperationType="%%14674", SubjectUserName="evil")
        self.assertIn("winevt-adminsdholder-acl-modified.yml", self.fired(ev))

    def test_dns_client(self):
        ev = rec("Microsoft-Windows-DNS-Client/Operational", 3008, QueryName="c2.duckdns.org")
        self.assertIn("winevt-dns-dynamic-dns-provider.yml", self.fired(ev))

    def test_bits(self):
        ev = rec("Microsoft-Windows-Bits-Client/Operational", 59, url="https://pastebin.com/raw/abc", name="j")
        self.assertIn("winevt-bits-download-file-sharing-site.yml", self.fired(ev))

    def test_sysmon_lsass_access(self):
        ev = rec("Microsoft-Windows-Sysmon/Operational", 10, SourceImage="C:\\Users\\Public\\x.exe",
                 TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1010")
        got = self.fired(ev)
        self.assertIn("sysmon-access-lsass-memory-read.yml", got)
        self.assertIn("sysmon-access-lsass-from-script-or-user-folder.yml", got)

    def test_sysmon_network_outbound_ip(self):
        ev = rec("Microsoft-Windows-Sysmon/Operational", 3, Image="C:\\Windows\\System32\\certutil.exe",
                 Initiated="true", SourceIp="192.168.0.5", DestinationIp="198.51.100.7", DestinationPort="443")
        self.assertEqual(ev.src_ip, "198.51.100.7")  # 밖으로 나간 연결은 상대 주소가 '바깥 주소'
        self.assertIn("sysmon-net-certutil-public-ip.yml", self.fired(ev))
        self.assertIn("certutil.exe", ev.message)  # 메시지가 비면 핵심 필드로 요약

    def test_sysmon_registry_av_disabled(self):
        ev = rec("Microsoft-Windows-Sysmon/Operational", 13, EventType="SetValue",
                 Image="C:\\Windows\\regedit.exe",
                 TargetObject="HKLM\\System\\CurrentControlSet\\Services\\V3Svc\\Start", Details="DWORD (0x00000004)")
        self.assertIn("kr-av-registry-service-start-disabled.yml", self.fired(ev))

    def test_sysmon_pipe(self):
        ev = rec("Microsoft-Windows-Sysmon/Operational", 17, PipeName="\\postex_1234", Image="C:\\x\\rundll32.exe")
        self.assertIn("sysmon-pipe-c2-framework-default.yml", self.fired(ev))

    def test_benign_quiet(self):
        ev = rec("Microsoft-Windows-DNS-Client/Operational", 3008, QueryName="www.naver.com")
        self.assertNotIn("winevt-dns-dynamic-dns-provider.yml", self.fired(ev))


if __name__ == "__main__":
    unittest.main()
