"""클라우드 서버 계정 로그(AWS CloudTrail · Azure 활동 로그 · GCP 감사 로그)와 쿠버네티스 감사 로그.

클라우드 사고 1순위는 서버 안이 아니라 '계정' 쪽에서 난다: 액세스 키 유출 → 관리자 권한 부여 → 방화벽(보안그룹) 개방
→ 저장소 공개 → 로그 끄기 → 안 쓰는 지역에 채굴 서버 생성. 이걸 각 클라우드의 공식 API 로 5분마다 읽어 탐지한다.

- AWS: CloudTrail LookupEvents (서명은 SigV4 를 직접 구현). 권한은 cloudtrail:LookupEvents 하나만 있으면 된다.
- Azure: Activity Log REST API (구독의 '읽기 권한자' 또는 '모니터링 읽기 권한자').
- GCP: Cloud Logging entries:list 로 감사 로그(cloudaudit.googleapis.com) 조회 (roles/logging.viewer).
- 쿠버네티스: API 서버 감사 로그 파일(JSON 한 줄씩)을 기존 파일 수집기로 읽는다 (k8s_parser).

켜져 있을 때만 해당 클라우드 공식 주소로 통신하고, 받은 로그는 이 PC 에만 저장한다.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timezone

from . import pki
from .cloud import CloudError, _clean_ip, _iso, _parse_time, http
from .models import Alert, Event

# ====================================================================== AWS SigV4 서명


def _h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _hm(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.~")


def sigv4_signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    return _hm(_hm(_hm(_hm(("AWS4" + secret).encode(), date), region), service), "aws4_request")


def sigv4(method: str, url: str, headers: dict, body: bytes, access_key: str, secret: str, region: str,
          service: str, amz_date: str, session_token: str = "") -> dict:
    """AWS Signature Version 4. 서명에 쓴 헤더 + Authorization 을 담은 새 헤더 dict 를 돌려준다."""
    u = urllib.parse.urlsplit(url)
    h = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    h["host"] = u.netloc
    h["x-amz-date"] = amz_date
    if session_token:
        h["x-amz-security-token"] = session_token
    params = sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    cq = "&".join(f"{_q(k)}={_q(v)}" for k, v in params)
    path = urllib.parse.quote(u.path or "/", safe="/-_.~")
    signed = ";".join(sorted(h))
    canon = "\n".join([method, path, cq, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, _h(body or b"")])
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _h(canon.encode())])
    sig = hmac.new(sigv4_signing_key(secret, date, region, service), sts.encode(), hashlib.sha256).hexdigest()
    out = {k: v for k, v in headers.items()}
    out["X-Amz-Date"] = amz_date
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"
    out["_canonical"] = canon  # 시험용 (전송 전에 제거)
    return out


def _ip(v) -> str | None:
    """CloudTrail 의 sourceIPAddress 는 'ec2.amazonaws.com' 같은 서비스 이름일 때가 있어 IP 만 남긴다."""
    v = _clean_ip(v)
    try:
        return str(ipaddress.ip_address(v)) if v else None
    except ValueError:
        return None


AWS_REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "ap-northeast-1", "ap-northeast-2",
               "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ap-south-1", "ca-central-1", "eu-central-1",
               "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "sa-east-1"]


class AWSSource:
    name = "aws"
    label = "AWS"
    TARGET = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"

    def __init__(self, c: dict, kv, http_fn=http, sleep=time.sleep):
        self.key_id = os.environ.get("SELS_AWS_ACCESS_KEY_ID", "") or c.get("access_key_id", "")
        self.secret = os.environ.get("SELS_AWS_SECRET_ACCESS_KEY", "") or c.get("secret_access_key", "")
        self.token = os.environ.get("SELS_AWS_SESSION_TOKEN", "") or c.get("session_token", "")
        if not (self.key_id and self.secret):
            raise CloudError("액세스 키가 필요합니다 (환경변수 SELS_AWS_ACCESS_KEY_ID / SELS_AWS_SECRET_ACCESS_KEY)")
        self.regions = list(c.get("regions") or ["ap-northeast-2"])
        # 안 쓰는 지역의 채굴 서버 생성 등을 보려면 모든 지역을 읽어야 한다 (지역별 API)
        self.watch = list(c.get("watch_regions") or (AWS_REGIONS if c.get("watch_all_regions", True) else self.regions))
        for r in self.regions:
            if r not in self.watch:
                self.watch.append(r)
        self.kv, self.http, self.sleep = kv, http_fn, sleep
        self.warning = ""

    def _call(self, region: str, payload: dict) -> dict:
        url = f"https://cloudtrail.{region}.amazonaws.com/"
        body = json.dumps(payload).encode()
        amz = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        hd = sigv4("POST", url, {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": self.TARGET},
                   body, self.key_id, self.secret, region, "cloudtrail", amz, self.token)
        hd.pop("_canonical", None)
        st, _, raw = self.http("POST", url, hd, body)
        if st != 200:
            raise CloudError(f"{region}: HTTP {st} {raw[:200].decode('utf-8', 'replace')}")
        return json.loads(raw or b"{}")

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        seen = deque(json.loads(self.kv.get("cloud:aws:seen") or "[]"), maxlen=20000)
        seen_set = set(seen)
        out, errors = [], []
        for region in self.watch:
            key = f"cloud:aws:last:{region}"
            last = float(self.kv.get(key) or now - 3600)
            start = max(last - 900, now - 7 * 86400)  # CloudTrail 반영 지연(최대 15분) 만큼 겹쳐 읽음
            token, newest, pages = None, last, 0
            try:
                while pages < 20:
                    p = {"StartTime": int(start), "EndTime": int(now), "MaxResults": 50}
                    if token:
                        p["NextToken"] = token
                    d = self._call(region, p)
                    for e in d.get("Events") or []:
                        eid = e.get("EventId")
                        if not eid or eid in seen_set:
                            continue
                        seen.append(eid)
                        seen_set.add(eid)
                        newest = max(newest, float(e.get("EventTime") or 0))
                        out.append({**e, "_region": region})
                    token = d.get("NextToken")
                    pages += 1
                    if not token:
                        break
                    self.sleep(0.6)  # 지역당 초당 2회 제한
                self.kv.set(key, str(newest))
            except Exception as ex:  # noqa: BLE001  지역 하나(사용 안 함 설정 등)가 실패해도 나머지는 읽는다
                errors.append(str(ex)[:160])
        self.kv.set("cloud:aws:seen", json.dumps(list(seen)))
        self.warning = "; ".join(errors)[:400]
        if errors and len(errors) == len(self.watch):
            raise CloudError("모든 지역 조회 실패: " + errors[0])
        return out

    @staticmethod
    def to_events(rec: dict) -> list[Event]:
        try:
            ct = json.loads(rec.get("CloudTrailEvent") or "{}")
        except ValueError:
            ct = {}
        ui = ct.get("userIdentity") or {}
        user = ui.get("userName") or ui.get("arn") or ui.get("principalId") or rec.get("Username")
        if ui.get("type") == "Root":
            user = "root"
        ip = _ip(ct.get("sourceIPAddress"))
        name = ct.get("eventName") or rec.get("EventName") or ""
        region = ct.get("awsRegion") or rec.get("_region") or ""
        err = ct.get("errorCode") or ""
        msg = f"{ct.get('eventSource', '')} {name} user={user or '-'} ip={ip or ct.get('sourceIPAddress') or '-'} region={region}"
        if err:
            msg += f" error={err}"
        return [Event(source="aws", host=f"AWS {ct.get('recipientAccountId') or ''}".strip(), message=msg,
                      raw=json.dumps(ct, ensure_ascii=False)[:4000], src_ip=ip, user=user,
                      fields={"name": name, "service": ct.get("eventSource", ""), "error": err,
                              "params": ct.get("requestParameters") or {}, "response": ct.get("responseElements") or {},
                              "extra": ct.get("additionalEventData") or {}, "ui_type": ui.get("type", ""),
                              "region": region},
                      ts=_parse_time(ct.get("eventTime", "")) if ct.get("eventTime") else float(rec.get("EventTime") or time.time()))]


# ====================================================================== Azure 활동 로그
class AzureSource:
    name = "azure"
    label = "Azure"
    MGMT = "https://management.azure.com"

    def __init__(self, c: dict, kv, http_fn=http):
        self.tenant = str(c.get("tenant_id") or "").strip()
        self.client_id = str(c.get("client_id") or "").strip()
        self.secret = os.environ.get("SELS_AZURE_SECRET", "") or c.get("client_secret", "")
        subs = c.get("subscription_ids") or ([c["subscription_id"]] if c.get("subscription_id") else [])
        self.subs = [str(s).strip() for s in subs if s]
        if not (self.tenant and self.client_id and self.secret and self.subs):
            raise CloudError("tenant_id, client_id, subscription_ids, 비밀값(SELS_AZURE_SECRET)이 모두 필요합니다")
        self.kv, self.http = kv, http_fn
        self._token, self._exp = "", 0.0
        self.warning = ""

    def token(self) -> str:
        if self._token and time.time() < self._exp - 60:
            return self._token
        body = urllib.parse.urlencode({"client_id": self.client_id, "client_secret": self.secret,
                                       "scope": f"{self.MGMT}/.default", "grant_type": "client_credentials"}).encode()
        st, _, raw = self.http("POST", f"https://login.microsoftonline.com/{urllib.parse.quote(self.tenant)}/oauth2/v2.0/token",
                               {"Content-Type": "application/x-www-form-urlencoded"}, body)
        if st != 200:
            raise CloudError(f"Azure 로그인 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
        d = json.loads(raw)
        self._token, self._exp = d["access_token"], time.time() + float(d.get("expires_in", 3600))
        return self._token

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        seen = deque(json.loads(self.kv.get("cloud:azure:seen") or "[]"), maxlen=20000)
        seen_set = set(seen)
        out = []
        for sub in self.subs:
            key = f"cloud:azure:last:{sub}"
            last = float(self.kv.get(key) or now - 3600)
            start = max(last - 900, now - 89 * 86400)
            flt = f"eventTimestamp ge '{_iso(start)}Z' and eventTimestamp le '{_iso(now)}Z'"
            url = (f"{self.MGMT}/subscriptions/{urllib.parse.quote(sub)}/providers/Microsoft.Insights/eventtypes/"
                   f"management/values?api-version=2015-04-01&$filter={urllib.parse.quote(flt)}")
            newest, pages = last, 0
            while url and pages < 50:
                if not url.startswith(self.MGMT + "/"):  # 토큰을 다른 곳으로 보내지 않음
                    raise CloudError("예상하지 않은 nextLink 주소")
                st, _, raw = self.http("GET", url, {"Authorization": "Bearer " + self.token()})
                if st != 200:
                    raise CloudError(f"{sub}: HTTP {st} {raw[:200].decode('utf-8', 'replace')}")
                d = json.loads(raw or b"{}")
                for v in d.get("value") or []:
                    eid = v.get("eventDataId") or v.get("id")
                    if not eid or eid in seen_set:
                        continue
                    seen.append(eid)
                    seen_set.add(eid)
                    newest = max(newest, _parse_time(v.get("eventTimestamp", "")))
                    out.append(v)
                url = d.get("nextLink")
                pages += 1
            self.kv.set(key, str(newest))
        self.kv.set("cloud:azure:seen", json.dumps(list(seen)))
        return out

    @staticmethod
    def to_events(v: dict) -> list[Event]:
        op = ((v.get("operationName") or {}).get("value") or "")
        status = ((v.get("status") or {}).get("value") or "")
        props = v.get("properties") or {}
        ip = _ip((v.get("httpRequest") or {}).get("clientIpAddress") or (v.get("claims") or {}).get("ipaddr"))
        user = v.get("caller") or None
        sub = v.get("subscriptionId") or ""
        msg = f"{op} status={status} caller={user or '-'} ip={ip or '-'} resource={v.get('resourceId', '')}"
        return [Event(source="azure", host=f"Azure {sub}".strip(), message=msg,
                      raw=json.dumps(v, ensure_ascii=False)[:4000], src_ip=ip, user=user,
                      fields={"op": op, "status": status, "props": props, "resource": v.get("resourceId", "")},
                      ts=_parse_time(v.get("eventTimestamp", "")))]


# ====================================================================== GCP 감사 로그
class GCPSource:
    name = "gcp"
    label = "GCP"
    API = "https://logging.googleapis.com/v2/entries:list"
    SCOPE = "https://www.googleapis.com/auth/logging.read"

    def __init__(self, c: dict, kv, http_fn=http, base_dir: str = "."):
        path = c.get("service_account_file") or ""
        path = path if not path or os.path.isabs(path) else os.path.join(base_dir, path)
        self.projects = [str(p).strip() for p in (c.get("project_ids") or ([c["project_id"]] if c.get("project_id") else []))]
        if not (path and os.path.exists(path) and self.projects):
            raise CloudError("service_account_file(서비스 계정 키 JSON)과 project_ids 가 필요합니다")
        with open(path, encoding="utf-8") as f:
            sa = json.load(f)
        self.client_email = sa["client_email"]
        self.token_uri = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
        if not self.token_uri.startswith("https://"):
            raise CloudError("token_uri 가 https 가 아닙니다")
        self.key = pki.RSAKey.from_pem(sa["private_key"])
        self.kv, self.http = kv, http_fn
        self._token, self._exp = "", 0.0
        self.warning = ""

    def token(self) -> str:
        if self._token and time.time() < self._exp - 60:
            return self._token
        now = int(time.time())
        jwt = pki.jwt_rs256({"iss": self.client_email, "scope": self.SCOPE, "aud": self.token_uri,
                             "iat": now, "exp": now + 3600}, self.key)
        body = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                       "assertion": jwt}).encode()
        st, _, raw = self.http("POST", self.token_uri, {"Content-Type": "application/x-www-form-urlencoded"}, body)
        if st != 200:
            raise CloudError(f"GCP 인증 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
        d = json.loads(raw)
        self._token, self._exp = d["access_token"], time.time() + float(d.get("expires_in", 3600))
        return self._token

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        seen = deque(json.loads(self.kv.get("cloud:gcp:seen") or "[]"), maxlen=20000)
        seen_set = set(seen)
        out = []
        for proj in self.projects:
            key = f"cloud:gcp:last:{proj}"
            last = float(self.kv.get(key) or now - 3600)
            flt = f'logName:"cloudaudit.googleapis.com" AND timestamp>="{_iso(last - 600)}Z"'
            token, newest, pages = "", last, 0
            while pages < 20:
                body = {"resourceNames": [f"projects/{proj}"], "filter": flt, "orderBy": "timestamp asc",
                        "pageSize": 1000}
                if token:
                    body["pageToken"] = token
                st, _, raw = self.http("POST", self.API, {"Authorization": "Bearer " + self.token(),
                                                          "Content-Type": "application/json"},
                                       json.dumps(body).encode())
                if st != 200:
                    raise CloudError(f"{proj}: HTTP {st} {raw[:200].decode('utf-8', 'replace')}")
                d = json.loads(raw or b"{}")
                for e in d.get("entries") or []:
                    eid = e.get("insertId")
                    if not eid or eid in seen_set:
                        continue
                    seen.append(eid)
                    seen_set.add(eid)
                    newest = max(newest, _parse_time(e.get("timestamp", "")))
                    out.append(e)
                token = d.get("nextPageToken") or ""
                pages += 1
                if not token:
                    break
            self.kv.set(key, str(newest))
        self.kv.set("cloud:gcp:seen", json.dumps(list(seen)))
        return out

    @staticmethod
    def to_events(e: dict) -> list[Event]:
        pp = e.get("protoPayload") or {}
        method = pp.get("methodName") or ""
        user = (pp.get("authenticationInfo") or {}).get("principalEmail")
        ip = _ip((pp.get("requestMetadata") or {}).get("callerIp"))
        log_name = e.get("logName") or ""
        proj = log_name.split("/")[1] if log_name.startswith("projects/") else ""
        code = (pp.get("status") or {}).get("code") or 0
        msg = f"{pp.get('serviceName', '')} {method} user={user or '-'} ip={ip or '-'} resource={pp.get('resourceName', '')}"
        if code:
            msg += f" status={code}"
        return [Event(source="gcp", host=f"GCP {proj}".strip(), message=msg, raw=json.dumps(e, ensure_ascii=False)[:4000],
                      src_ip=ip, user=user,
                      fields={"method": method, "service": pp.get("serviceName", ""), "code": code,
                              "request": pp.get("request") or {}, "service_data": pp.get("serviceData") or {},
                              "resource": pp.get("resourceName", ""),
                              "zone": ((e.get("resource") or {}).get("labels") or {}).get("zone", "")},
                      ts=_parse_time(e.get("timestamp", "")))]


# ====================================================================== 쿠버네티스 감사 로그 (파일)
def k8s_parser(line: str, host: str | None = None) -> Event | None:
    """API 서버 감사 로그 한 줄(JSON) → Event. 요청 하나가 여러 단계로 기록되므로 응답 완료 단계만 쓴다."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if d.get("kind") != "Event" or not str(d.get("apiVersion", "")).startswith("audit.k8s.io"):
        return None
    if d.get("stage") not in (None, "ResponseComplete", "Panic"):
        return None
    u = d.get("user") or {}
    ref = d.get("objectRef") or {}
    code = (d.get("responseStatus") or {}).get("code") or 0
    ips = d.get("sourceIPs") or []
    verb = d.get("verb") or ""
    res = ref.get("resource") or ""
    sub = ref.get("subresource") or ""
    msg = (f"{verb} {res}{'/' + sub if sub else ''} ns={ref.get('namespace') or '-'} name={ref.get('name') or '-'} "
           f"user={u.get('username') or '-'} code={code}")
    return Event(source="k8s", host=host or "kubernetes", message=msg, raw=line[:4000],
                 src_ip=_ip(ips[0]) if ips else None, user=u.get("username"),
                 fields={"verb": verb, "resource": res, "sub": sub, "ns": ref.get("namespace") or "",
                         "name": ref.get("name") or "", "code": int(code), "groups": u.get("groups") or [],
                         "uri": d.get("requestURI") or "", "req": d.get("requestObject") or {},
                         "decision": (d.get("annotations") or {}).get("authorization.k8s.io/decision", ""),
                         "ua": d.get("userAgent") or ""},
                 ts=_parse_time(d.get("stageTimestamp") or d.get("requestReceivedTimestamp") or ""))


# ====================================================================== 탐지
OPEN_CIDRS = ("0.0.0.0/0", "::/0", "*", "Internet", "Any", "any")
ADMIN_PORTS = {22, 3389, 3306, 1433, 5432, 6379, 27017, 9200, 23, 445}
AZ_PRIVILEGED_ROLES = {"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
                       "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
                       "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator"}
GCP_PRIVILEGED = ("roles/owner", "roles/editor", "roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin",
                  "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin")
PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
K8S_HEALTH = ("/healthz", "/livez", "/readyz", "/version", "/openapi", "/.well-known")
WORKLOADS = ("pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs")


def _walk(o):
    """중첩 dict/list 의 모든 값."""
    if isinstance(o, dict):
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)
    else:
        yield o


def _ports(perm: dict) -> tuple[int | None, int | None]:
    try:
        return int(perm.get("fromPort")), int(perm.get("toPort"))
    except (TypeError, ValueError):
        return None, None


def _port_desc(lo, hi) -> tuple[str, bool]:
    if lo is None or lo in (-1, 0) and hi in (-1, 65535, None):
        return "모든 포트", True
    risky = any(lo <= p <= (hi if hi is not None else lo) for p in ADMIN_PORTS)
    return (f"{lo}" if lo == hi else f"{lo}-{hi}"), risky


def _parse_port_ranges(ports) -> tuple[str, bool]:
    """'22', '3389', '*', '1000-2000' 목록."""
    items = [ports] if isinstance(ports, (str, int)) else list(ports or [])
    if not items:
        return "모든 포트", True
    risky = False
    for p in items:
        p = str(p)
        if p in ("*", "0-65535"):
            return "모든 포트", True
        lo, _, hi = p.partition("-")
        try:
            lo_i, hi_i = int(lo), int(hi or lo)
        except ValueError:
            continue
        if any(lo_i <= x <= hi_i for x in ADMIN_PORTS):
            risky = True
    return ",".join(str(x) for x in items), risky


class CloudInfraDetector:
    """AWS / Azure / GCP / 쿠버네티스 이벤트에서 경보를 만든다 (engine.add_detector). 다른 수집원은 무시한다."""

    SOURCES = ("aws", "azure", "gcp", "k8s")
    LABEL = {"aws": "AWS", "azure": "Azure", "gcp": "GCP", "k8s": "Kubernetes"}

    def __init__(self, cfg: dict | None = None):
        c = (cfg or {}).get("cloud") or {}
        aws = c.get("aws") or {}
        self.aws_regions = set(aws.get("regions") or ["ap-northeast-2"])
        gcp = c.get("gcp") or {}
        self.gcp_regions = [str(r) for r in (gcp.get("regions") or [])]
        k8s = c.get("k8s") or {}
        self.secret_readers = list(k8s.get("secret_readers") or [])
        det = c.get("detection") or {}
        self.window = float(det.get("window", 600))
        self.fail_threshold = int(det.get("console_fail_threshold", 5))
        self.delete_threshold = int(det.get("mass_delete_threshold", 20))
        self.denied_threshold = int(det.get("denied_threshold", 20))
        self.buckets: dict = defaultdict(deque)

    # ---------------------------------------------------------------- 공통
    def _a(self, ev, rid, title, sev, cat, mitre, desc):
        return Alert(rule_id=rid, title=f"[{self.LABEL[ev.source]}] {title}", severity=sev, category=cat, mitre=mitre,
                     src_ip=ev.src_ip, user=ev.user, host=ev.host, source=ev.source, description=desc,
                     samples=[ev.message[:500]], ts=ev.ts)

    def _count(self, key, t) -> int:
        q = self.buckets[key]
        q.append(t)
        while q and q[0] < t - self.window:
            q.popleft()
        return len(q)

    def process(self, ev) -> list:
        if ev.source not in self.SOURCES:
            return []
        fn = getattr(self, "_" + ev.source)
        try:
            return fn(ev) or []
        except (TypeError, ValueError, AttributeError, KeyError):  # 예상 못한 레코드 모양 때문에 수집이 멈추면 안 됨
            return []

    # ---------------------------------------------------------------- AWS
    def _aws(self, ev):
        f = ev.fields
        n, p, err = f.get("name", ""), f.get("params") or {}, f.get("error", "")
        p = p if isinstance(p, dict) else {}
        out = []
        who = ev.user or "-"
        if n == "ConsoleLogin":
            res = (f.get("response") or {}).get("ConsoleLogin", "")
            mfa = (f.get("extra") or {}).get("MFAUsed", "")
            if res == "Failure" or err:
                c = self._count(("aws-login-fail", ev.src_ip or who), ev.ts)
                if c == self.fail_threshold:
                    out.append(self._a(ev, "cloud.aws.console_fail", "콘솔 로그인 실패 반복", 3, "credential-access",
                                       "T1110", f"{ev.src_ip or '-'} 에서 {int(self.window // 60)}분 안에 AWS 콘솔 로그인 실패 {c}회"))
            elif f.get("ui_type") == "Root":
                out.append(self._a(ev, "cloud.aws.root_login", "루트 계정 콘솔 로그인" + (" (2단계 인증 없음)" if mfa == "No" else ""),
                                   4 if mfa == "No" else 3, "credential-access", "T1078.004",
                                   f"루트 계정은 평소에 쓰지 않아야 합니다. {ev.src_ip or '-'} 에서 로그인, MFA={mfa or '?'}"))
            return out
        if err:  # 실패한 요청: 권한 없는 요청이 반복되면 유출된 키로 둘러보는 중일 수 있음
            if "AccessDenied" in err or "Unauthorized" in err:
                c = self._count(("aws-denied", who), ev.ts)
                if c == self.denied_threshold:
                    out.append(self._a(ev, "cloud.aws.access_denied", "권한 없는 요청 반복 (유출된 키로 탐색 의심)", 2,
                                       "discovery", "T1580", f"{who} 이(가) {int(self.window // 60)}분 안에 거부된 요청 {c}회"))
            return out
        if n in ("CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"):
            target = p.get("userName") or who
            out.append(self._a(ev, "cloud.aws.access_key", "IAM 액세스 키·콘솔 비밀번호 생성" if n == "CreateAccessKey" else
                               "IAM 콘솔 비밀번호 생성·변경", 3, "persistence", "T1098.001", f"{who} → {target}: {n}"))
        elif n == "CreateUser":
            out.append(self._a(ev, "cloud.aws.create_user", "IAM 사용자 생성", 2, "persistence", "T1136.003",
                               f"{who} 이(가) 사용자 {p.get('userName', '-')} 생성"))
        elif n in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy",
                   "PutGroupPolicy"):
            arn = str(p.get("policyArn") or "")
            doc = str(p.get("policyDocument") or "")
            if arn.endswith("/AdministratorAccess") or arn.endswith("/IAMFullAccess") or \
                    ('"Action":"*"' in doc.replace(" ", "") and '"Resource":"*"' in doc.replace(" ", "")):
                tgt = p.get("userName") or p.get("roleName") or p.get("groupName") or "-"
                out.append(self._a(ev, "cloud.aws.admin_grant", "관리자 권한 부여", 3, "privilege-escalation", "T1098.003",
                                   f"{who} 이(가) {tgt} 에 {arn or '모든 권한 정책'} 부여"))
        elif n in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
            out += self._aws_sg(ev, p, who)
        elif n in ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs",
                   "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteDeliveryChannel"):
            out.append(self._a(ev, "cloud.aws.logging_off", "감사 로그 기록 중지·변경", 4 if n in ("StopLogging", "DeleteTrail") else 3,
                               "defense-evasion", "T1562.008", f"{who} 이(가) {n} 실행 ({p.get('name') or p.get('trailName') or ''})"))
        elif n in ("DeleteDetector", "UpdateDetector", "DisassociateFromMasterAccount", "DisableSecurityHub",
                   "DeleteMembers", "StopMonitoringMembers"):
            if n != "UpdateDetector" or p.get("enable") is False:
                out.append(self._a(ev, "cloud.aws.guardduty_off", "보안 감시 서비스(GuardDuty·Security Hub) 끄기", 4,
                                   "defense-evasion", "T1562.001", f"{who} 이(가) {n} 실행"))
        elif n in ("PutBucketAcl", "PutBucketPolicy", "PutObjectAcl"):
            s = json.dumps(p)
            if "AllUsers" in s or "AuthenticatedUsers" in s or self._policy_public(p.get("bucketPolicy") or p.get("policy")):
                out.append(self._a(ev, "cloud.aws.s3_public", "S3 저장소를 누구나 볼 수 있게 공개", 4, "exfiltration", "T1530",
                                   f"{who} 이(가) 버킷 {p.get('bucketName', '-')} 공개 ({n})"))
        elif n in ("PutBucketPublicAccessBlock", "PutAccountPublicAccessBlock", "DeleteBucketPublicAccessBlock",
                   "DeleteAccountPublicAccessBlock"):
            cfgb = p.get("PublicAccessBlockConfiguration") or p.get("publicAccessBlock") or {}
            flags = [v for k, v in cfgb.items() if k.lower().startswith(("block", "ignore", "restrict"))] if isinstance(cfgb, dict) else []
            if n.startswith("Delete") or any(v is False or str(v).lower() == "false" for v in flags):
                out.append(self._a(ev, "cloud.aws.s3_public", "S3 공개 차단 설정 해제", 3, "exfiltration", "T1530",
                                   f"{who} 이(가) {p.get('bucketName') or '계정 전체'} 의 공개 차단을 해제 ({n})"))
        elif n in ("ScheduleKeyDeletion", "DisableKey"):
            out.append(self._a(ev, "cloud.aws.kms_delete", "암호화 키 삭제 예약·비활성화", 3, "impact", "T1485",
                               f"{who} 이(가) KMS 키 {p.get('keyId', '-')} {n}"))
        if n in ("RunInstances", "CreateFunction20150331", "CreateFunction", "RequestSpotInstances", "RunTask",
                 "CreateCluster") and f.get("region") and f.get("region") not in self.aws_regions:
            out.append(self._a(ev, "cloud.aws.unused_region", "평소 안 쓰는 지역에 서버 생성 (채굴 의심)", 4, "impact", "T1496",
                               f"{who} 이(가) {f.get('region')} 지역에서 {n} 실행 (사용 지역: {', '.join(sorted(self.aws_regions))})"))
        if n.startswith(("Delete", "Terminate")) and n not in ("DeleteBucketPublicAccessBlock",):
            c = self._count(("aws-del", who), ev.ts)
            if c == self.delete_threshold:
                out.append(self._a(ev, "cloud.aws.mass_delete", "자원 대량 삭제", 4, "impact", "T1485",
                                   f"{who} 이(가) {int(self.window // 60)}분 안에 삭제 요청 {c}건 (마지막: {n})"))
        return out

    @staticmethod
    def _policy_public(pol) -> bool:
        if not pol:
            return False
        if isinstance(pol, str):
            try:
                pol = json.loads(pol)
            except ValueError:
                return '"Principal":"*"' in pol.replace(" ", "")
        for st in (pol.get("Statement") or []) if isinstance(pol, dict) else []:
            pr = st.get("Principal")
            if st.get("Effect") == "Allow" and (pr == "*" or (isinstance(pr, dict) and pr.get("AWS") == "*")) \
                    and not st.get("Condition"):
                return True
        return False

    def _aws_sg(self, ev, p, who):
        perms = (p.get("ipPermissions") or {}).get("items") or []
        found = []
        for perm in perms:
            cidrs = [r.get("cidrIp") for r in (perm.get("ipRanges") or {}).get("items") or []] + \
                    [r.get("cidrIpv6") for r in (perm.get("ipv6Ranges") or {}).get("items") or []]
            if any(c in OPEN_CIDRS for c in cidrs):
                lo, hi = _ports(perm)
                if perm.get("ipProtocol") in ("-1", -1):
                    lo, hi = None, None
                found.append(_port_desc(lo, hi))
        if not found and any(v in ("0.0.0.0/0", "::/0") for v in _walk(p)):  # 다른 형식의 요청
            found.append(("알 수 없음", True))
        if not found:
            return []
        risky = any(r for _, r in found)
        return [self._a(ev, "cloud.aws.sg_open", "보안그룹을 인터넷 전체에 개방" + (" (관리 포트)" if risky else ""),
                        4 if risky else 2, "defense-evasion", "T1562.007",
                        f"{who} 이(가) {p.get('groupId', '-')} 에 0.0.0.0/0 허용: 포트 {', '.join(d for d, _ in found)}")]

    # ---------------------------------------------------------------- Azure
    def _azure(self, ev):
        f = ev.fields
        op, status = (f.get("op") or "").lower(), (f.get("status") or "")
        if status not in ("Succeeded", "Accepted", ""):
            return []
        props = f.get("props") or {}
        body = props.get("requestbody") or props.get("requestBody") or ""
        if isinstance(body, dict):
            body = json.dumps(body)
        who = ev.user or "-"
        if op == "microsoft.authorization/roleassignments/write":
            role = next((name for gid, name in AZ_PRIVILEGED_ROLES.items() if gid in body.lower()), None)
            if role:
                return [self._a(ev, "cloud.azure.admin_grant", f"관리자 역할({role}) 부여", 3, "privilege-escalation",
                                "T1098.003", f"{who} 이(가) {f.get('resource') or '-'} 에 {role} 역할 할당")]
            return []
        if op in ("microsoft.network/networksecuritygroups/securityrules/write",
                  "microsoft.network/networksecuritygroups/write"):
            try:
                b = json.loads(body) if body else {}
            except ValueError:
                b = {}
            rules = [b] if "properties" in b and op.endswith("securityrules/write") else \
                ((b.get("properties") or {}).get("securityRules") or [])
            for r in rules:
                pr = r.get("properties") or {}
                srcs = [pr.get("sourceAddressPrefix")] + list(pr.get("sourceAddressPrefixes") or [])
                if pr.get("access") == "Allow" and pr.get("direction", "Inbound") == "Inbound" and \
                        any(s in OPEN_CIDRS for s in srcs if s):
                    ports = pr.get("destinationPortRange") or pr.get("destinationPortRanges") or "*"
                    desc, risky = _parse_port_ranges(ports)
                    return [self._a(ev, "cloud.azure.nsg_open", "네트워크 보안 그룹을 인터넷 전체에 개방" + (" (관리 포트)" if risky else ""),
                                    4 if risky else 2, "defense-evasion", "T1562.007",
                                    f"{who} 이(가) {f.get('resource') or '-'} 에 인터넷 허용 규칙: 포트 {desc}")]
            return []
        if op == "microsoft.insights/diagnosticsettings/delete" or op == "microsoft.insights/logprofiles/delete":
            return [self._a(ev, "cloud.azure.logging_off", "진단 로그 설정 삭제", 3, "defense-evasion", "T1562.008",
                            f"{who} 이(가) {f.get('resource') or '-'} 의 로그 전송 설정을 삭제")]
        if op == "microsoft.security/pricings/write" and '"free"' in body.lower():
            return [self._a(ev, "cloud.azure.defender_off", "클라우드용 Defender 끄기", 4, "defense-evasion", "T1562.001",
                            f"{who} 이(가) Defender 요금제를 Free 로 변경")]
        if op == "microsoft.storage/storageaccounts/write" and '"allowblobpublicaccess":true' in body.replace(" ", "").lower():
            return [self._a(ev, "cloud.azure.storage_public", "스토리지 공개 접근 허용", 3, "exfiltration", "T1530",
                            f"{who} 이(가) {f.get('resource') or '-'} 의 공개 접근을 허용")]
        if op in ("microsoft.keyvault/vaults/delete", "microsoft.keyvault/vaults/keys/delete"):
            return [self._a(ev, "cloud.azure.kms_delete", "키 자격 증명 모음(Key Vault) 삭제", 3, "impact", "T1485",
                            f"{who} 이(가) {f.get('resource') or '-'} 삭제")]
        if op.endswith("/delete"):
            c = self._count(("az-del", who), ev.ts)
            if c == self.delete_threshold:
                return [self._a(ev, "cloud.azure.mass_delete", "자원 대량 삭제", 4, "impact", "T1485",
                                f"{who} 이(가) {int(self.window // 60)}분 안에 삭제 {c}건")]
        return []

    # ---------------------------------------------------------------- GCP
    def _gcp(self, ev):
        f = ev.fields
        if f.get("code"):
            return []
        m = f.get("method") or ""
        who = ev.user or "-"
        req = f.get("request") or {}
        deltas = ((f.get("service_data") or {}).get("policyDelta") or {}).get("bindingDeltas") or []
        out = []
        if m.endswith("SetIamPolicy") or m == "storage.setIamPermissions":
            for d in deltas:
                if d.get("action") != "ADD":
                    continue
                if d.get("member") in PUBLIC_MEMBERS:
                    out.append(self._a(ev, "cloud.gcp.public", "누구나 접근할 수 있게 공개 (allUsers)", 4, "exfiltration",
                                       "T1530", f"{who} 이(가) {f.get('resource') or '-'} 에 {d.get('member')} → {d.get('role')}"))
                elif d.get("role") in GCP_PRIVILEGED:
                    out.append(self._a(ev, "cloud.gcp.admin_grant", "관리자 권한 부여", 3, "privilege-escalation", "T1098.003",
                                       f"{who} 이(가) {d.get('member')} 에 {d.get('role')} 부여"))
            return out
        if m.endswith("CreateServiceAccountKey"):
            return [self._a(ev, "cloud.gcp.sa_key", "서비스 계정 키 생성", 3, "persistence", "T1098.001",
                            f"{who} 이(가) {f.get('resource') or '-'} 키 생성")]
        if m.startswith(("v1.compute.firewalls.", "beta.compute.firewalls.")) and m.rsplit(".", 1)[-1] in ("insert", "patch", "update"):
            if req.get("direction", "INGRESS") == "INGRESS" and any(r in ("0.0.0.0/0", "::/0") for r in req.get("sourceRanges") or []) \
                    and not req.get("disabled"):
                ports = []
                for a in req.get("allowed") or req.get("alloweds") or []:
                    ports += a.get("ports") or (["*"] if a.get("IPProtocol", a.get("ipProtocol")) in ("all",) or not a.get("ports") else [])
                desc, risky = _parse_port_ranges(ports or ["*"])
                return [self._a(ev, "cloud.gcp.fw_open", "방화벽을 인터넷 전체에 개방" + (" (관리 포트)" if risky else ""),
                                4 if risky else 2, "defense-evasion", "T1562.007",
                                f"{who} 이(가) {f.get('resource') or '-'} 에 0.0.0.0/0 허용: 포트 {desc}")]
            return []
        if m.endswith(("ConfigServiceV2.DeleteSink", "ConfigServiceV2.UpdateSink", "ConfigServiceV2.DeleteBucket",
                       "ConfigServiceV2.UpdateCmekSettings", "ConfigServiceV2.CreateExclusion")):
            return [self._a(ev, "cloud.gcp.logging_off", "감사 로그 전송·보관 설정 변경", 3, "defense-evasion", "T1562.008",
                            f"{who} 이(가) {m.rsplit('.', 1)[-1]} 실행 ({f.get('resource') or '-'})")]
        if m.endswith(("DestroyCryptoKeyVersion", "DisableCryptoKeyVersion")):
            return [self._a(ev, "cloud.gcp.kms_delete", "암호화 키 파기·비활성화", 3, "impact", "T1485",
                            f"{who} 이(가) {f.get('resource') or '-'} {m.rsplit('.', 1)[-1]}")]
        if m.endswith("compute.instances.insert") and self.gcp_regions:
            zone = f.get("zone") or ""
            if zone and not any(zone.startswith(r) for r in self.gcp_regions):
                return [self._a(ev, "cloud.gcp.unused_region", "평소 안 쓰는 지역에 서버 생성 (채굴 의심)", 4, "impact", "T1496",
                                f"{who} 이(가) {zone} 에 VM 생성 (사용 지역: {', '.join(self.gcp_regions)})")]
        if m.endswith(".delete"):
            c = self._count(("gcp-del", who), ev.ts)
            if c == self.delete_threshold:
                return [self._a(ev, "cloud.gcp.mass_delete", "자원 대량 삭제", 4, "impact", "T1485",
                                f"{who} 이(가) {int(self.window // 60)}분 안에 삭제 {c}건")]
        return []

    # ---------------------------------------------------------------- 쿠버네티스
    @staticmethod
    def _podspec(res: str, req: dict) -> dict:
        spec = req.get("spec") or {}
        if res == "pods":
            return spec
        if res == "cronjobs":
            return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        return (spec.get("template") or {}).get("spec") or {}

    def _k8s(self, ev):
        f = ev.fields
        verb, res, sub, ns, code = f["verb"], f["resource"], f["sub"], f["ns"], f["code"]
        user = ev.user or "-"
        ok = code < 400 if code else f.get("decision") != "forbid"
        out = []
        if code in (401, 403):
            c = self._count(("k8s-denied", ev.src_ip or user), ev.ts)
            if c == self.denied_threshold:
                out.append(self._a(ev, "cloud.k8s.denied", "권한 없는 API 요청 반복", 2, "discovery", "T1613",
                                   f"{ev.src_ip or user} 에서 {int(self.window // 60)}분 안에 거부된 요청 {c}회"))
            return out
        if not ok:
            return out
        if user == "system:anonymous" and not any(f["uri"].startswith(h) for h in K8S_HEALTH):
            out.append(self._a(ev, "cloud.k8s.anonymous", "익명 사용자의 API 요청이 허용됨", 3, "initial-access", "T1078.001",
                               f"로그인하지 않은 요청이 {verb} {f['uri'][:120]} 에 성공 (출발지 {ev.src_ip or '-'})"))
        if res == "pods" and sub in ("exec", "attach") and verb in ("create", "get"):
            out.append(self._a(ev, "cloud.k8s.exec", "실행 중인 컨테이너 안에서 명령 실행 (kubectl exec)", 3, "execution", "T1609",
                               f"{user} 이(가) {ns}/{f['name']} 에 {sub}"))
        if res in WORKLOADS and verb in ("create", "update", "patch") and not sub:
            spec = self._podspec(res, f.get("req") or {})
            bad = []
            for k in ("hostNetwork", "hostPID", "hostIPC"):
                if spec.get(k) is True:
                    bad.append(k)
            if any("hostPath" in (v or {}) for v in spec.get("volumes") or []):
                bad.append("hostPath")
            for ct in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                sc = ct.get("securityContext") or {}
                if sc.get("privileged") is True:
                    bad.append("privileged")
                caps = (sc.get("capabilities") or {}).get("add") or []
                if any(c in ("SYS_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE") for c in caps):
                    bad.append("cap:" + ",".join(caps))
            if bad:
                out.append(self._a(ev, "cloud.k8s.privileged", "호스트 권한을 가진 컨테이너 생성 (탈출 위험)", 3,
                                   "privilege-escalation", "T1611", f"{user} 이(가) {ns}/{f['name']} ({res}) 생성: {', '.join(sorted(set(bad)))}"))
            if ns == "kube-system" and verb == "create" and not user.startswith("system:"):
                out.append(self._a(ev, "cloud.k8s.kube_system", "kube-system 에 워크로드 생성", 2, "persistence", "T1610",
                                   f"{user} 이(가) kube-system 에 {res}/{f['name']} 생성"))
        if res in ("clusterrolebindings", "rolebindings") and verb in ("create", "update", "patch"):
            req = f.get("req") or {}
            role = (req.get("roleRef") or {}).get("name", "")
            subjects = [s.get("name") for s in req.get("subjects") or []]
            if any(s in ("system:anonymous", "system:unauthenticated", "system:authenticated") for s in subjects):
                out.append(self._a(ev, "cloud.k8s.anon_binding", "익명·전체 사용자에게 권한 부여", 4, "privilege-escalation",
                                   "T1098", f"{user} 이(가) {', '.join(subjects)} 에 {role} 부여"))
            elif role == "cluster-admin":
                out.append(self._a(ev, "cloud.k8s.cluster_admin", "cluster-admin 권한 부여", 3, "privilege-escalation",
                                   "T1098", f"{user} 이(가) {', '.join(s or '-' for s in subjects)} 에 cluster-admin 부여"))
        if res == "secrets" and verb in ("list", "watch") and not ns:
            if not (user.startswith(("system:kube-", "system:node:", "system:apiserver")) or user in self.secret_readers):
                out.append(self._a(ev, "cloud.k8s.secrets_list", "클러스터 전체 시크릿 조회", 3, "credential-access",
                                   "T1552.007", f"{user} 이(가) 모든 네임스페이스의 시크릿을 {verb}"))
        return out
