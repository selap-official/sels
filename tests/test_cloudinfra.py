"""클라우드 서버 계정 로그(AWS/Azure/GCP)와 쿠버네티스 감사 로그 시험 (가짜 HTTP, 실제 통신 없음)."""
import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels import cloud, cloudinfra  # noqa: E402
from sels.storage import Storage  # noqa: E402
from tests.test_ops_features import KV, FakeEngine, fake_http, key  # noqa: E402

T0 = 1_800_000_000.0


def det(**cloud_cfg):
    return cloudinfra.CloudInfraDetector({"cloud": cloud_cfg})


def rules(d, evs):
    return [a.rule_id for e in evs for a in d.process(e)]


# ====================================================================== SigV4
class TestSigV4(unittest.TestCase):
    def test_aws_documented_example(self):
        # AWS 문서의 서명 예제 (IAM ListUsers, 2015-08-30)
        secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
        k = cloudinfra.sigv4_signing_key(secret, "20150830", "us-east-1", "iam")
        self.assertEqual(k.hex(), "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")
        h = cloudinfra.sigv4("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
                             {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, b"",
                             "AKIDEXAMPLE", secret, "us-east-1", "iam", "20150830T123600Z")
        self.assertEqual(cloudinfra._h(h["_canonical"].encode()),
                         "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59")
        self.assertEqual(h["Authorization"],
                         "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
                         "SignedHeaders=content-type;host;x-amz-date, "
                         "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")

    def test_session_token_signed(self):
        h = cloudinfra.sigv4("POST", "https://cloudtrail.ap-northeast-2.amazonaws.com/", {"X-Amz-Target": "x"}, b"{}",
                             "AK", "SK", "ap-northeast-2", "cloudtrail", "20261204T000000Z", "TOKEN")
        self.assertIn("x-amz-security-token", h["Authorization"])
        self.assertEqual(h["X-Amz-Security-Token"], "TOKEN")


# ====================================================================== AWS
def ct(name, ui=None, params=None, ip="203.0.113.9", region="ap-northeast-2", error=None, response=None, extra=None,
       eid="e1", t="2026-12-04T01:00:00Z"):
    rec = {"eventVersion": "1.08", "eventTime": t, "eventSource": "iam.amazonaws.com", "eventName": name,
           "awsRegion": region, "sourceIPAddress": ip, "recipientAccountId": "111122223333",
           "userIdentity": ui or {"type": "IAMUser", "userName": "dev", "arn": "arn:aws:iam::111122223333:user/dev"},
           "requestParameters": params, "responseElements": response, "additionalEventData": extra}
    if error:
        rec["errorCode"] = error
    return {"EventId": eid, "EventName": name, "EventTime": T0, "CloudTrailEvent": json.dumps(rec)}


def aws_ev(*a, **k):
    return cloudinfra.AWSSource.to_events(ct(*a, **k))[0]


class TestAWS(unittest.TestCase):
    def test_poll_regions_paging_dedupe(self):
        calls = []

        def resp(url, headers, data):
            body = json.loads(data)
            calls.append((url, headers, body))
            self.assertEqual(headers["X-Amz-Target"], cloudinfra.AWSSource.TARGET)
            self.assertTrue(headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKTEST/"))
            self.assertNotIn("_canonical", headers)
            if "cloudtrail.us-west-2" in url:
                return 400, {}, {"__type": "UnrecognizedClientException"}
            if body.get("NextToken") == "n2":
                return 200, {}, {"Events": [ct("CreateUser", eid="e2", params={"userName": "x"})]}
            return 200, {}, {"Events": [ct("ConsoleLogin", eid="e1")], "NextToken": "n2"}
        http = fake_http([("POST", "https://cloudtrail.", resp)])
        kv = KV()
        with mock.patch.dict(os.environ, {"SELS_AWS_ACCESS_KEY_ID": "AKTEST", "SELS_AWS_SECRET_ACCESS_KEY": "s"}):
            src = cloudinfra.AWSSource({"regions": ["ap-northeast-2"], "watch_regions": ["ap-northeast-2", "us-west-2"]},
                                       kv, http, sleep=lambda s: None)
        recs = src.poll(now=T0)
        self.assertEqual([r["EventId"] for r in recs], ["e1", "e2"])
        self.assertIn("us-west-2", src.warning)       # 한 지역 실패는 경고로만
        self.assertEqual(src.poll(now=T0 + 60), [])   # 중복 제거
        self.assertEqual(calls[0][2]["MaxResults"], 50)

    def test_requires_keys(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(cloud.CloudError):
                cloudinfra.AWSSource({}, KV(), fake_http([]))

    def test_all_regions_fail(self):
        http = fake_http([("POST", "https://cloudtrail.", (403, {}, {"m": "denied"}))])
        src = cloudinfra.AWSSource({"access_key_id": "a", "secret_access_key": "b", "watch_regions": ["ap-northeast-2"]},
                                   KV(), http, sleep=lambda s: None)
        with self.assertRaises(cloud.CloudError):
            src.poll(now=T0)

    def test_to_event(self):
        e = aws_ev("CreateAccessKey", ip="ec2.amazonaws.com")
        self.assertEqual((e.source, e.user, e.src_ip, e.host), ("aws", "dev", None, "AWS 111122223333"))
        self.assertEqual(e.fields["region"], "ap-northeast-2")

    def test_rules(self):
        d = det(aws={"regions": ["ap-northeast-2"]})
        root = {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}
        a = d.process(aws_ev("ConsoleLogin", ui=root, response={"ConsoleLogin": "Success"}, extra={"MFAUsed": "No"}))
        self.assertEqual([(x.rule_id, x.severity) for x in a], [("cloud.aws.root_login", 4)])
        fails = [aws_ev("ConsoleLogin", response={"ConsoleLogin": "Failure"}, ip="198.51.100.4") for _ in range(5)]
        self.assertEqual(rules(d, fails), ["cloud.aws.console_fail"])
        self.assertEqual(rules(d, [aws_ev("CreateAccessKey", params={"userName": "backdoor"})]), ["cloud.aws.access_key"])
        self.assertEqual(rules(d, [aws_ev("AttachUserPolicy", params={"userName": "x",
                                                                      "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})]),
                         ["cloud.aws.admin_grant"])
        self.assertEqual(rules(d, [aws_ev("AttachUserPolicy", params={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})]), [])
        sg = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                                                             "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        a = d.process(aws_ev("AuthorizeSecurityGroupIngress", params=sg))
        self.assertEqual((a[0].rule_id, a[0].severity), ("cloud.aws.sg_open", 4))
        sg443 = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443,
                                                                "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        self.assertEqual(d.process(aws_ev("AuthorizeSecurityGroupIngress", params=sg443))[0].severity, 2)
        internal = {"ipPermissions": {"items": [{"fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}
        self.assertEqual(rules(d, [aws_ev("AuthorizeSecurityGroupIngress", params=internal)]), [])
        self.assertEqual(rules(d, [aws_ev("StopLogging", params={"name": "main"})]), ["cloud.aws.logging_off"])
        self.assertEqual(rules(d, [aws_ev("DeleteDetector", params={"detectorId": "d"})]), ["cloud.aws.guardduty_off"])
        pol = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]})
        self.assertEqual(rules(d, [aws_ev("PutBucketPolicy", params={"bucketName": "b", "bucketPolicy": pol})]),
                         ["cloud.aws.s3_public"])
        acl = {"bucketName": "b", "AccessControlPolicy": {"AccessControlList": {"Grant": [
            {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}}}
        self.assertEqual(rules(d, [aws_ev("PutBucketAcl", params=acl)]), ["cloud.aws.s3_public"])
        pab = {"bucketName": "b", "PublicAccessBlockConfiguration": {"BlockPublicAcls": False, "BlockPublicPolicy": True}}
        self.assertEqual(rules(d, [aws_ev("PutBucketPublicAccessBlock", params=pab)]), ["cloud.aws.s3_public"])
        self.assertEqual(rules(d, [aws_ev("ScheduleKeyDeletion", params={"keyId": "k"})]), ["cloud.aws.kms_delete"])
        self.assertEqual(rules(d, [aws_ev("RunInstances", region="sa-east-1")]), ["cloud.aws.unused_region"])
        self.assertEqual(rules(d, [aws_ev("RunInstances", region="ap-northeast-2")]), [])
        dels = [aws_ev("TerminateInstances", eid=str(i)) for i in range(20)]
        self.assertEqual(rules(d, dels), ["cloud.aws.mass_delete"])
        denied = [aws_ev("ListBuckets", error="AccessDenied", ip="198.51.100.77") for _ in range(20)]
        self.assertEqual(rules(d, denied), ["cloud.aws.access_denied"])


# ====================================================================== Azure
def az(op, body=None, status="Succeeded", eid="a1", caller="kim@corp.kr"):
    v = {"eventDataId": eid, "operationName": {"value": op}, "status": {"value": status}, "caller": caller,
         "eventTimestamp": "2026-12-04T01:00:00.1234567Z", "subscriptionId": "sub-1",
         "resourceId": "/subscriptions/sub-1/resourceGroups/rg/x", "httpRequest": {"clientIpAddress": "203.0.113.30"},
         "properties": {"requestbody": json.dumps(body) if body is not None else ""}}
    return v


def az_ev(*a, **k):
    return cloudinfra.AzureSource.to_events(az(*a, **k))[0]


class TestAzure(unittest.TestCase):
    def test_poll_and_nextlink_guard(self):
        base = "https://management.azure.com/subscriptions/sub-1/providers/Microsoft.Insights/eventtypes/management/values"
        http = fake_http([
            ("POST", "https://login.microsoftonline.com/t1/oauth2/v2.0/token", (200, {}, {"access_token": "AZ", "expires_in": 3600})),
            ("GET", base + "?api-version=2015-04-01&$filter=",
             (200, {}, {"value": [az("x/write", eid="1")], "nextLink": "https://management.azure.com/next"})),
            ("GET", "https://management.azure.com/next", (200, {}, {"value": [az("x/write", eid="1"), az("y/write", eid="2")]})),
        ])
        src = cloudinfra.AzureSource({"tenant_id": "t1", "client_id": "c", "client_secret": "s", "subscription_ids": ["sub-1"]},
                                     KV(), http)
        recs = src.poll(now=T0)
        self.assertEqual([r["eventDataId"] for r in recs], ["1", "2"])
        self.assertIn("eventTimestamp%20ge", http.calls[1][1])
        evil = fake_http([
            ("POST", "https://login.microsoftonline.com/", (200, {}, {"access_token": "AZ"})),
            ("GET", "https://management.azure.com/", (200, {}, {"value": [], "nextLink": "https://evil.example/steal"})),
        ])
        src2 = cloudinfra.AzureSource({"tenant_id": "t1", "client_id": "c", "client_secret": "s", "subscription_id": "sub-1"},
                                      KV(), evil)
        with self.assertRaises(cloud.CloudError):
            src2.poll(now=T0)
        self.assertFalse(any("evil" in c[1] for c in evil.calls))  # 토큰을 다른 곳으로 보내지 않음

    def test_rules(self):
        d = det()
        owner = {"properties": {"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                                "principalId": "p"}}
        self.assertEqual(rules(d, [az_ev("Microsoft.Authorization/roleAssignments/write", owner)]), ["cloud.azure.admin_grant"])
        self.assertEqual(rules(d, [az_ev("Microsoft.Authorization/roleAssignments/write", owner, status="Started")]), [])
        rdp = {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*",
                              "destinationPortRange": "3389", "protocol": "Tcp"}}
        a = d.process(az_ev("Microsoft.Network/networkSecurityGroups/securityRules/write", rdp))
        self.assertEqual((a[0].rule_id, a[0].severity), ("cloud.azure.nsg_open", 4))
        deny = {"properties": {"access": "Deny", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRange": "*"}}
        self.assertEqual(rules(d, [az_ev("Microsoft.Network/networkSecurityGroups/securityRules/write", deny)]), [])
        self.assertEqual(rules(d, [az_ev("Microsoft.Insights/diagnosticSettings/delete")]), ["cloud.azure.logging_off"])
        self.assertEqual(rules(d, [az_ev("Microsoft.Security/pricings/write", {"properties": {"pricingTier": "Free"}})]),
                         ["cloud.azure.defender_off"])
        self.assertEqual(rules(d, [az_ev("Microsoft.Storage/storageAccounts/write",
                                         {"properties": {"allowBlobPublicAccess": True}})]), ["cloud.azure.storage_public"])
        dels = [az_ev("Microsoft.Compute/virtualMachines/delete", eid=str(i)) for i in range(20)]
        self.assertEqual(rules(d, dels), ["cloud.azure.mass_delete"])


# ====================================================================== GCP
def gcp(method, request=None, deltas=None, eid="g1", code=0, zone=""):
    e = {"insertId": eid, "logName": "projects/proj-1/logs/cloudaudit.googleapis.com%2Factivity",
         "timestamp": "2026-12-04T01:00:00.123456789Z", "resource": {"labels": {"zone": zone}},
         "protoPayload": {"methodName": method, "serviceName": "x.googleapis.com", "resourceName": "projects/proj-1/x",
                          "authenticationInfo": {"principalEmail": "dev@corp.kr"},
                          "requestMetadata": {"callerIp": "203.0.113.40"}, "request": request or {},
                          "serviceData": {"policyDelta": {"bindingDeltas": deltas}} if deltas else {}}}
    if code:
        e["protoPayload"]["status"] = {"code": code}
    return e


def gcp_ev(*a, **k):
    return cloudinfra.GCPSource.to_events(gcp(*a, **k))[0]


class TestGCP(unittest.TestCase):
    def test_poll_with_jwt(self):
        k = key()
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sa.json"), "w", encoding="utf-8") as f:
            json.dump({"client_email": "soc@p.iam.gserviceaccount.com", "private_key": k.pkcs1_pem(),
                       "token_uri": "https://oauth2.googleapis.com/token"}, f)
        claims = {}

        def token(url, headers, data):
            jwt = parse_qs(data.decode())["assertion"][0]
            h, c, s = jwt.split(".")
            pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
            claims.update(json.loads(base64.urlsafe_b64decode(pad(c))))
            claims["_valid"] = k.verify_sha256(f"{h}.{c}".encode(), base64.urlsafe_b64decode(pad(s)))
            return 200, {}, {"access_token": "GG", "expires_in": 3600}
        bodies = []

        def entries(url, headers, data):
            b = json.loads(data)
            bodies.append(b)
            if b.get("pageToken") == "p2":
                return 200, {}, {"entries": [gcp("x", eid="2")]}
            return 200, {}, {"entries": [gcp("x", eid="1")], "nextPageToken": "p2"}
        http = fake_http([("POST", "https://oauth2.googleapis.com/token", token),
                          ("POST", cloudinfra.GCPSource.API, entries)])
        src = cloudinfra.GCPSource({"service_account_file": "sa.json", "project_ids": ["proj-1"]}, KV(), http, d)
        recs = src.poll(now=T0)
        self.assertTrue(claims["_valid"])
        self.assertEqual(claims["scope"], cloudinfra.GCPSource.SCOPE)
        self.assertNotIn("sub", claims)
        self.assertEqual([r["insertId"] for r in recs], ["1", "2"])
        self.assertEqual(bodies[0]["resourceNames"], ["projects/proj-1"])
        self.assertIn('logName:"cloudaudit.googleapis.com"', bodies[0]["filter"])
        self.assertEqual(src.poll(now=T0 + 60), [])

    def test_rules(self):
        d = det(gcp={"regions": ["asia-northeast3"]})
        e = gcp_ev("SetIamPolicy", deltas=[{"action": "ADD", "role": "roles/owner", "member": "user:evil@gmail.com"}])
        self.assertEqual((e.host, e.user), ("GCP proj-1", "dev@corp.kr"))
        self.assertEqual(rules(d, [e]), ["cloud.gcp.admin_grant"])
        self.assertEqual(rules(d, [gcp_ev("storage.setIamPermissions",
                                          deltas=[{"action": "ADD", "role": "roles/storage.objectViewer", "member": "allUsers"}])]),
                         ["cloud.gcp.public"])
        self.assertEqual(rules(d, [gcp_ev("SetIamPolicy", deltas=[{"action": "REMOVE", "role": "roles/owner", "member": "user:x"}])]), [])
        fw = {"direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "alloweds": [{"IPProtocol": "tcp", "ports": ["22"]}]}
        a = d.process(gcp_ev("v1.compute.firewalls.insert", request=fw))
        self.assertEqual((a[0].rule_id, a[0].severity), ("cloud.gcp.fw_open", 4))
        self.assertEqual(rules(d, [gcp_ev("google.logging.v2.ConfigServiceV2.DeleteSink")]), ["cloud.gcp.logging_off"])
        self.assertEqual(rules(d, [gcp_ev("google.iam.admin.v1.CreateServiceAccountKey")]), ["cloud.gcp.sa_key"])
        self.assertEqual(rules(d, [gcp_ev("DestroyCryptoKeyVersion")]), ["cloud.gcp.kms_delete"])
        self.assertEqual(rules(d, [gcp_ev("v1.compute.instances.insert", zone="us-central1-a")]), ["cloud.gcp.unused_region"])
        self.assertEqual(rules(d, [gcp_ev("v1.compute.instances.insert", zone="asia-northeast3-a")]), [])
        self.assertEqual(rules(d, [gcp_ev("SetIamPolicy", code=7,
                                          deltas=[{"action": "ADD", "role": "roles/owner", "member": "user:x"}])]), [])  # 실패한 요청


# ====================================================================== 쿠버네티스
def k8s(verb, resource, ns="default", name="web", sub=None, user="dev", code=201, req=None, stage="ResponseComplete",
        uri="/api/v1/x", groups=None):
    d = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "auditID": "id", "stage": stage,
         "requestURI": uri, "verb": verb, "user": {"username": user, "groups": groups or []}, "sourceIPs": ["10.0.0.9"],
         "objectRef": {"resource": resource, "namespace": ns, "name": name}, "responseStatus": {"code": code},
         "requestObject": req, "stageTimestamp": "2026-12-04T01:00:00.000000Z"}
    if sub:
        d["objectRef"]["subresource"] = sub
    if ns is None:
        del d["objectRef"]["namespace"]
    return json.dumps(d)


class TestK8s(unittest.TestCase):
    def test_parser(self):
        self.assertIsNone(cloudinfra.k8s_parser(k8s("get", "pods", stage="RequestReceived")))
        self.assertIsNone(cloudinfra.k8s_parser("not json"))
        self.assertIsNone(cloudinfra.k8s_parser(json.dumps({"kind": "Other"})))
        e = cloudinfra.k8s_parser(k8s("create", "pods", sub="exec"), "cluster-a")
        self.assertEqual((e.source, e.host, e.user, e.src_ip), ("k8s", "cluster-a", "dev", "10.0.0.9"))
        self.assertIn("pods/exec", e.message)

    def test_rules(self):
        d = det()
        p = lambda *a, **k: cloudinfra.k8s_parser(k8s(*a, **k), "c1")  # noqa: E731
        self.assertEqual(rules(d, [p("create", "pods", sub="exec")]), ["cloud.k8s.exec"])
        priv = {"spec": {"hostPID": True, "containers": [{"name": "x", "securityContext": {"privileged": True}}],
                         "volumes": [{"name": "r", "hostPath": {"path": "/"}}]}}
        a = d.process(p("create", "pods", req=priv))
        self.assertEqual(a[0].rule_id, "cloud.k8s.privileged")
        self.assertIn("hostPath", a[0].description)
        ds = {"spec": {"template": {"spec": {"hostNetwork": True, "containers": [{"name": "x"}]}}}}
        self.assertEqual(rules(d, [p("create", "daemonsets", ns="kube-system", req=ds)]),
                         ["cloud.k8s.privileged", "cloud.k8s.kube_system"])
        self.assertEqual(rules(d, [p("create", "pods", req={"spec": {"containers": [{"name": "ok"}]}})]), [])
        crb = {"roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "intern"}]}
        self.assertEqual(rules(d, [p("create", "clusterrolebindings", ns=None, req=crb)]), ["cloud.k8s.cluster_admin"])
        anon = {"roleRef": {"name": "view"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}
        self.assertEqual(rules(d, [p("create", "clusterrolebindings", ns=None, req=anon)]), ["cloud.k8s.anon_binding"])
        self.assertEqual(rules(d, [p("list", "secrets", ns=None, code=200, user="system:serviceaccount:app:sa")]),
                         ["cloud.k8s.secrets_list"])
        self.assertEqual(rules(d, [p("list", "secrets", ns=None, code=200, user="system:kube-controller-manager")]), [])
        self.assertEqual(rules(d, [p("get", "pods", code=200, user="system:anonymous")]), ["cloud.k8s.anonymous"])
        self.assertEqual(rules(d, [p("get", "", code=200, user="system:anonymous", uri="/healthz")]), [])
        denied = [p("list", "secrets", code=403, user="x") for _ in range(20)]
        self.assertEqual(rules(d, denied), ["cloud.k8s.denied"])


# ====================================================================== 수집기 통합
class TestCollector(unittest.TestCase):
    def test_aws_through_collector(self):
        st = Storage(os.path.join(tempfile.mkdtemp(), "c.db"))
        eng = FakeEngine(st)
        http = fake_http([("POST", "https://cloudtrail.", (200, {}, {"Events": [ct("StopLogging", eid="z")]}))])
        cfg = {"cloud": {"aws": {"enabled": True, "access_key_id": "a", "secret_access_key": "b",
                                 "watch_regions": ["ap-northeast-2"]},
                         "azure": {"enabled": True}}}  # azure 는 설정이 모자라 오류 상태
        cc = cloud.CloudCollector(cfg, st, eng, http_fn=http)
        self.assertEqual(cc.poll_once(), 1)
        self.assertEqual(eng.events[0].source, "aws")
        s = cc.status()["sources"]
        self.assertTrue(s["aws"]["ok"])
        self.assertIn("설정 오류", s["azure"]["last_error"])
        alerts = det().process(eng.events[0])
        self.assertEqual(alerts[0].rule_id, "cloud.aws.logging_off")

    def test_other_sources_ignored(self):
        from sels.models import Event
        self.assertEqual(det().process(Event(source="web", host="h", message="m", raw="m")), [])


if __name__ == "__main__":
    unittest.main()
