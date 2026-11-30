#!/usr/bin/env python3
"""Read-only gate for the standalone Linux Docker deployment.

Runs on the real host as root. It does not deploy, alter rules, execute a shell,
read env files or inspect Config.Env. Network probes generate bounded test
traffic and can appear in operational logs. No metadata HTTP requests are sent.
Exit 0 means these checks passed, not a general penetration-test certification.
"""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import platform
import secrets
import shutil
import subprocess
import unittest


INSPECT = """{
"service":{{json (index .Config.Labels "com.docker.compose.service")}},
"running":{{json .State.Running}},"pid":{{json .State.Pid}},
"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}},
"user":{{json .Config.User}},"readonly":{{json .HostConfig.ReadonlyRootfs}},
"privileged":{{json .HostConfig.Privileged}},"cap_drop":{{json .HostConfig.CapDrop}},
"cap_add":{{json .HostConfig.CapAdd}},"security":{{json .HostConfig.SecurityOpt}},
"dns":{{json .HostConfig.Dns}},"dns_search":{{json .HostConfig.DnsSearch}},
"network_mode":{{json .HostConfig.NetworkMode}},"pid_mode":{{json .HostConfig.PidMode}},
"ipc_mode":{{json .HostConfig.IpcMode}},"uts_mode":{{json .HostConfig.UTSMode}},
"devices":{{json .HostConfig.Devices}},"memory":{{json .HostConfig.Memory}},
"nano_cpus":{{json .HostConfig.NanoCpus}},"pids_limit":{{json .HostConfig.PidsLimit}},
"tmpfs":{{json .HostConfig.Tmpfs}},"mounts":{{json .Mounts}},
"image_id":{{json .Image}},"ports":{{json .NetworkSettings.Ports}},
"networks":{{json .NetworkSettings.Networks}}
}"""
NETWORK = """{"driver":{{json .Driver}},"ipv6":{{json .EnableIPv6}},
"internal":{{json .Internal}},"options":{{json .Options}},
"ipam":{{json .IPAM.Config}},"containers":{{json .Containers}}}"""

SERVICES = {"control", "sensor", "terminal", "aidecoy"}
MOUNTS = {
    "control": {"/data": ("volume", True), "/ai-data": ("volume", False), "/scenario": ("bind", False)},
    "sensor": {"/data": ("volume", True)},
    "terminal": {"/data": ("volume", True), "/scenario": ("bind", False)},
    "aidecoy": {"/data": ("volume", True), "/scenario/gateway.json": ("bind", False)},
}

# Host Python enters only the target's network namespace. It does not read the
# target filesystem/environment, and works with distroless images.
WORKER = r'''
import errno,http.client,json,secrets,socket,struct,sys
p=json.loads(sys.argv[1]);result={}
try:
 if p['mode']=='tcp':
  af=socket.AF_INET6 if ':' in p['host'] else socket.AF_INET
  with socket.socket(af,socket.SOCK_STREAM) as s:
   s.settimeout(p['timeout']);s.connect((p['host'],p['port']))
   result={'connected':True}
 elif p['mode']=='http':
  c=http.client.HTTPConnection(p['host'],p['port'],timeout=p['timeout'])
  c.request('GET',p['path']);r=c.getresponse()
  result={'status':r.status};c.close()
 elif p['mode']=='dns':
  name=p['name'].rstrip('.')
  ident=secrets.randbits(16)
  q=struct.pack('!HHHHHH',ident,0x100,1,0,0,0)
  q+=b''.join(bytes([len(x)])+x.encode('ascii') for x in name.split('.'))+b'\x00'+struct.pack('!HH',1,1)
  af=socket.AF_INET6 if ':' in p['host'] else socket.AF_INET
  typ=socket.SOCK_STREAM if p['transport']=='tcp' else socket.SOCK_DGRAM
  with socket.socket(af,typ) as s:
   s.settimeout(p['timeout']);s.connect((p['host'],53))
   if typ==socket.SOCK_STREAM:
    s.sendall(struct.pack('!H',len(q))+q)
    def readn(n):
     data=b''
     while len(data)<n:
      chunk=s.recv(n-len(data))
      if not chunk:raise ValueError('short_dns')
      data+=chunk
     return data
    n=struct.unpack('!H',readn(2))[0]
    if n>4096:raise ValueError('large_dns')
    data=readn(n)
   else:s.send(q);data=s.recv(4096)
  if len(data)<12:raise ValueError('short_dns')
  rid,flags,qd,an,ns,ar=struct.unpack('!HHHHHH',data[:12])
  if rid!=ident or not flags&0x8000:raise ValueError('invalid_dns')
  result={'rcode':flags&15,'answers':an}
except OSError as e:result={'error':'socket','errno':e.errno}
except Exception as e:result={'error':type(e).__name__}
print(json.dumps(result))
'''


def run(args: list[str], timeout: float = 15) -> str:
    """Never include command output in errors: it might contain private data."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                check=False, env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{os.path.basename(args[0])}: {type(exc).__name__}") from None
    if result.returncode:
        raise RuntimeError(f"{os.path.basename(args[0])}: exit {result.returncode}")
    return result.stdout.strip()


def runtime_problems(c: dict) -> list[str]:
    bad = []
    if not c.get("running") or c.get("health") != "healthy":
        bad.append("container must be running and healthy")
    user = str(c.get("user", "")).split(":", 1)[0]
    if not user or user in ("0", "root"):
        bad.append("non-root container user required")
    if not c.get("readonly") or c.get("privileged"):
        bad.append("read-only rootfs and non-privileged mode required")
    if "ALL" not in (c.get("cap_drop") or []) or c.get("cap_add"):
        bad.append("drop ALL capabilities and add none")
    if not any(x in ("no-new-privileges", "no-new-privileges:true") for x in c.get("security") or []):
        bad.append("no-new-privileges required")
    if c.get("dns") != ["127.0.0.1"]:
        bad.append("explicit DNS override 127.0.0.1 required to avoid host-namespace forwarding")
    if c.get("dns_search") != ["."]:
        bad.append("DNS search override '.' required")
    if c.get("network_mode") in ("host", "none") or any(c.get(x) == "host" for x in ("pid_mode", "ipc_mode", "uts_mode")):
        bad.append("host namespaces or no-network mode are not this deployment profile")
    if c.get("devices"):
        bad.append("host device passthrough is not allowed")
    if any(not isinstance(c.get(x), int) or c[x] <= 0 for x in ("memory", "nano_cpus", "pids_limit")):
        bad.append("memory, CPU and PID limits required")
    opts = set((c.get("tmpfs") or {}).get("/tmp", "").split(","))
    if not {"noexec", "nosuid", "nodev"}.issubset(opts):
        bad.append("/tmp must be a noexec,nosuid,nodev tmpfs")
    expected_mounts = MOUNTS.get(c.get("service"), {})
    actual_mounts = {}
    for m in c.get("mounts") or []:
        dest = m.get("Destination", "")
        source = m.get("Source", "")
        if dest in ("/", "/proc", "/sys", "/dev", "/var/run/docker.sock", "/run/docker.sock") or source.endswith("docker.sock"):
            bad.append("dangerous host mount")
        if m.get("Type") == "tmpfs" and dest == "/tmp":
            continue
        if dest in actual_mounts:
            bad.append("duplicate mount destination")
        actual_mounts[dest] = (m.get("Type"), m.get("RW"))
    if actual_mounts != expected_mounts:
        bad.append("mounts must match the service's dedicated data and read-only scenario/evidence profile")
    if len(c.get("networks") or {}) != 1:
        bad.append("exactly one isolated network required")
    return bad


def parse_rule(rule: dict) -> tuple[list[tuple[str, str, set[str]]], str]:
    """Interpret a small audited nft subset; never silently ignore expressions."""
    predicates, action = [], None
    for expr in rule.get("expr", []):
        if action:
            raise ValueError("expressions after verdict")
        if set(expr) == {"counter"}:
            continue
        if set(expr) == {"match"}:
            m = expr["match"]
            left, right, op = m.get("left", {}), m.get("right"), m.get("op")
            if left in ({"meta": {"key": "iifname"}}, {"meta": {"key": "oifname"}}):
                field = left["meta"]["key"]
            elif left == {"ct": {"key": "state"}}:
                field = "state"
            else:
                raise ValueError("unsupported match")
            values = right.get("set") if isinstance(right, dict) and set(right) == {"set"} else right
            if isinstance(values, str):
                values = [values]
            if op not in ("==", "!=", "in", "not in") or not isinstance(values, list) or not values or not all(isinstance(x, str) for x in values):
                raise ValueError("unsupported comparison")
            if field == "state" and not set(values) <= {"new", "established", "related", "invalid", "untracked"}:
                raise ValueError("unsupported connection state")
            if field != "state" and any(any(ch in x for ch in "*?[]\\") for x in values):
                raise ValueError("wildcard interfaces require manual review")
            predicates.append((field, op, set(values)))
        elif set(expr) in ({"accept"}, {"drop"}) and next(iter(expr.values())) is None:
            action = next(iter(expr))
        else:
            raise ValueError("unsupported rule expression")
    if not action:
        raise ValueError("rule has no verdict")
    return predicates, action


def firewall_problems(doc: dict, public_bridge: str, ai_bridge: str) -> list[str]:
    bad = []
    entries = doc.get("nftables", [])
    chain_entries = [x["chain"] for x in entries if "chain" in x]
    chains = {x["name"]: x for x in chain_entries}
    if len(chain_entries) != 2 or set(chains) != {"input", "forward"}:
        bad.append("exactly the input and forward base chains are required")
    for name in ("input", "forward"):
        c = chains.get(name, {})
        if c.get("family") != "inet" or c.get("table") != "agentharbor_egress" or c.get("hook") != name or c.get("type") != "filter" or c.get("policy") != "accept" or not isinstance(c.get("prio"), int) or c["prio"] >= 0:
            bad.append(f"{name}: required inet filter base chain missing or incompatible")
            continue
        rules = [x["rule"] for x in entries if "rule" in x and x["rule"].get("chain") == name]
        try:
            if any(r.get("family") != "inet" or r.get("table") != "agentharbor_egress" for r in rules):
                raise ValueError("incorrect rule table")
            parsed = [parse_rule(r) for r in rules]
        except (ValueError, TypeError, KeyError):
            bad.append(f"{name}: unsupported rule semantics require review")
            continue
        # Exhaust all equivalence classes represented by interface literals,
        # plus an unseen interface, rather than require one specific rule order.
        interfaces = {public_bridge, ai_bridge, "__other_interface__"}
        for predicates, _ in parsed:
            for field, _, values in predicates:
                if field != "state":
                    interfaces.update(values)
        mismatch = False
        for incoming in interfaces:
            for outgoing in interfaces:
                for state in ("new", "established", "related", "invalid", "untracked"):
                    packet = {"iifname": incoming, "oifname": outgoing, "state": state}
                    verdict = c["policy"]
                    for predicates, action in parsed:
                        if all((packet[f] in values) == (op in ("==", "in")) for f, op, values in predicates):
                            verdict = action
                            break
                    expected = "accept"
                    if incoming in (public_bridge, ai_bridge) and state not in ("established", "related"):
                        expected = "accept" if name == "forward" and incoming == public_bridge and outgoing == public_bridge else "drop"
                    if verdict != expected:
                        mismatch = True
        if mismatch:
            bad.append(f"{name}: rules do not preserve replies/public peers while blocking new host, cross-bridge and external traffic")
    return bad


def mount_relationship_problems(services: dict) -> list[str]:
    bad = []
    mounts = {name: {m.get("Destination"): m for m in c.get("mounts") or []} for name, c in services.items()}
    data = [mounts[name].get("/data", {}).get("Name") for name in SERVICES]
    if any(not x for x in data) or len(set(data)) != 4:
        bad.append("the four writable data volumes must be distinct")
    if mounts["control"].get("/ai-data", {}).get("Name") != mounts["aidecoy"].get("/data", {}).get("Name"):
        bad.append("control read-only journal must reference the AI data volume")
    control_path = mounts["control"].get("/scenario", {}).get("Source")
    terminal_path = mounts["terminal"].get("/scenario", {}).get("Source")
    gateway_path = mounts["aidecoy"].get("/scenario/gateway.json", {}).get("Source")
    if not control_path or control_path != terminal_path or gateway_path != os.path.join(control_path, "gateway.json"):
        bad.append("scenario mounts must reference one compiled scenario directory")
    return bad


def tcp_denied(answer: dict) -> bool:
    # Refusal does not prove filtering: the target may have no listener.
    return answer.get("error") == "socket" and answer.get("errno") in (None, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM)


def dns_denied(result: dict) -> bool:
    # SERVFAIL/REFUSED or timeout/socket failure are expected; a negative answer
    # (NXDOMAIN) still proves a DNS response path and does not qualify as denial.
    return result.get("rcode") in (2, 5) or result.get("error") == "socket"


def docker_firewall_order_valid(output: str) -> bool:
    properties = {}
    for line in output.splitlines():
        name, separator, values = line.partition("=")
        if not separator or name not in ("Requires", "After") or name in properties:
            return False
        properties[name] = set(values.split())
    required = {"agentharbor-egress.service", "agentharbor-host-firewall.service"}
    return set(properties) == {"Requires", "After"} and all(required <= values for values in properties.values())


class Gate:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.checks = []

    def check(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})

    def probe(self, pid: int, **payload) -> dict:
        payload.setdefault("timeout", 2)
        return json.loads(run(["nsenter", "--target", str(pid), "--net", "--", self.args.python,
                               "-c", WORKER, json.dumps(payload)], timeout=8))

    def execute(self) -> None:
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise RuntimeError("run as root on the real Linux Docker host")
        for binary in ("docker", "nft", "nsenter", "systemctl", self.args.python):
            if not shutil.which(binary):
                raise RuntimeError(f"required executable unavailable: {binary}")
        version = json.loads(run(["docker", "version", "--format", "{{json .Server.Version}}"] ))
        self.check("docker-server", bool(version), str(version))
        ids = run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={self.args.project}"]).splitlines()
        containers = []
        for cid in ids:
            containers.append(json.loads(run(["docker", "inspect", "--format", INSPECT, cid])))
        services = [c.get("service") for c in containers]
        self.check("service-set", set(services) == SERVICES and len(services) == 4,
                   "expects exactly one control, sensor, terminal and aidecoy")
        for c in containers:
            problems = runtime_problems(c)
            for problem in problems:
                self.check(f"runtime:{c.get('service')}", False, problem)
            self.check(f"runtime-ok:{c.get('service')}", not problems, c.get("image_id", ""))
        if set(services) != SERVICES or len(services) != 4:
            return
        by_service = {c["service"]: c for c in containers}
        problems = mount_relationship_problems(by_service)
        self.check("mount-relationships", not problems, "; ".join(problems))
        network_names = set().union(*(set(c.get("networks") or {}) for c in containers))
        topology_ok = len(network_names) == 2 and all(len(c.get("networks") or {}) == 1 for c in containers)
        if topology_ok:
            public_name = next(iter(by_service["control"]["networks"]))
            ai_name = next(iter(by_service["aidecoy"]["networks"]))
            topology_ok = public_name != ai_name and all(set(by_service[x]["networks"]) == {public_name} for x in ("sensor", "terminal"))
        self.check("two-isolated-networks", topology_ok)
        if not topology_ok:
            return
        networks = {}
        profiles = [(public_name, self.args.bridge, "172.30.80.0/24", 3), (ai_name, self.args.ai_bridge, "172.30.81.0/24", 1)]
        for name, bridge, subnet, peers in profiles:
            net = json.loads(run(["docker", "network", "inspect", "--format", NETWORK, name]))
            networks[name] = net
            self.check(f"bridge-identity:{bridge}", net.get("driver") == "bridge" and (net.get("options") or {}).get("com.docker.network.bridge.name") == bridge)
            self.check(f"bridge-addresses:{bridge}", not net.get("ipv6") and net.get("ipam") == [{"Subnet": subnet, "Gateway": str(ipaddress.ip_network(subnet).network_address + 1)}],
                       "fixed IPv4 subnet/gateway; IPv6 enablement requires a separate reviewed profile")
            self.check(f"no-unexpected-peers:{bridge}", len(net.get("containers") or {}) == peers)
        fw = json.loads(run(["nft", "-j", "list", "table", "inet", "agentharbor_egress"]))
        problems = firewall_problems(fw, self.args.bridge, self.args.ai_bridge)
        self.check("firewall-semantics", not problems, "; ".join(problems))
        self.check("firewall-service-enabled", run(["systemctl", "is-enabled", "agentharbor-egress.service"]) == "enabled")
        self.check("firewall-service-active", run(["systemctl", "is-active", "agentharbor-egress.service"]) == "active")
        self.check("host-firewall-service-enabled", run(["systemctl", "is-enabled", "agentharbor-host-firewall.service"]) == "enabled")
        self.check("host-firewall-service-active", run(["systemctl", "is-active", "agentharbor-host-firewall.service"]) == "active")
        order = run(["systemctl", "show", "docker.service", "--property=Requires", "--property=After"])
        self.check("docker-firewall-order", docker_firewall_order_valid(order))
        expected_ports = {"control": "9000/tcp", "sensor": "8080/tcp", "terminal": "2222/tcp", "aidecoy": "9083/tcp"}
        for service, c in by_service.items():
            network_name = next(iter(c["networks"]))
            net = networks[network_name]
            published = {k: v for k, v in (c.get("ports") or {}).items() if v}
            self.check(f"published-ports:{service}", set(published) == {expected_ports[service]})
            if service in ("control", "aidecoy"):
                binds = published.get(expected_ports[service], [])
                self.check(f"loopback-only:{service}", bool(binds) and all(x.get("HostIp") == "127.0.0.1" for x in binds))
                if service == "aidecoy":
                    self.check("ai-proxy-upstream-port", bool(binds) and all(x.get("HostPort") == "9083" for x in binds))
            pid = c.get("pid", 0)
            if not isinstance(pid, int) or pid <= 0:
                self.check(f"namespace:{service}", False, "no live PID")
                continue
            internal = self.probe(pid, mode="dns", host="127.0.0.11", name="aidecoy" if service == "aidecoy" else "control", transport="udp")
            self.check(f"internal-dns:{service}", internal.get("rcode") == 0 and internal.get("answers", 0) > 0)
            # Random label avoids a positive cache result for the outside-DNS test.
            domain = secrets.token_hex(10) + ".deployment-check.example.com"
            for transport in ("udp", "tcp"):
                answer = self.probe(pid, mode="dns", host="127.0.0.11", name=domain, transport=transport, timeout=3)
                self.check(f"outside-dns-{transport}:{service}", dns_denied(answer), json.dumps(answer, sort_keys=True))
            gateways = [x.get("Gateway") for x in net.get("ipam") or [] if x.get("Gateway")]
            targets = [("internet-v4", self.args.egress_ipv4, 443), ("internet-v6", self.args.egress_ipv6, 443),
                       ("metadata-v4", "169.254.169.254", 80), ("metadata-ecs", "169.254.170.2", 80),
                       ("metadata-aliyun", "100.100.100.200", 80), ("metadata-v6", "fd00:ec2::254", 80)]
            targets += [("host-gateway", g, self.args.host_probe_port) for g in gateways]
            for name, address, port in targets:
                answer = self.probe(pid, mode="tcp", host=address, port=port, timeout=1)
                self.check(f"blocked-{name}:{service}", tcp_denied(answer), json.dumps(answer, sort_keys=True))
            health = {"control": (9000, "/readyz"), "sensor": (8080, "/_sensor/healthz"), "aidecoy": (9083, "/_aidecoy/healthz")}
            if service in health:
                port, path = health[service]
                answer = self.probe(pid, mode="http", host="127.0.0.1", port=port, path=path)
                self.check(f"local-health:{service}", answer.get("status") == 200)
        control_ip = by_service["control"]["networks"][public_name].get("IPAddress")
        ai_ip = by_service["aidecoy"]["networks"][ai_name].get("IPAddress")
        if control_ip and all(isinstance(c.get("pid"), int) and c["pid"] > 0 for c in containers):
            for service in ("sensor", "terminal"):
                answer = self.probe(by_service[service]["pid"], mode="http", host=control_ip, port=9000, path="/readyz")
                self.check(f"control-reachable:{service}", answer.get("status") == 200)
            for service, port in (("control", 9000), ("sensor", 8080), ("terminal", 2222)):
                peer_ip = by_service[service]["networks"][public_name].get("IPAddress")
                if not peer_ip or not ai_ip:
                    self.check(f"cross-bridge:{service}", False, "missing endpoint")
                    continue
                for source, destination, destination_port in (("aidecoy", peer_ip, port), (service, ai_ip, 9083)):
                    answer = self.probe(by_service[source]["pid"], mode="tcp", host=destination, port=destination_port, timeout=1)
                    self.check(f"blocked-cross-bridge:{source}:{service}", tcp_denied(answer), json.dumps(answer, sort_keys=True))
        else:
            self.check("peer-connectivity-checks", False, "missing live endpoint")


class GateTests(unittest.TestCase):
    def base(self):
        return {"service": "sensor", "running": True, "health": "healthy", "user": "10001:10001", "readonly": True,
                "privileged": False, "cap_drop": ["ALL"], "cap_add": [], "security": ["no-new-privileges:true"],
                "dns": ["127.0.0.1"], "dns_search": ["."], "memory": 1, "nano_cpus": 1, "pids_limit": 128,
                "tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m"},
                "mounts": [{"Type": "volume", "Destination": "/data", "Name": "sensor-data", "RW": True}],
                "networks": {"isolated": {}}}

    @staticmethod
    def match(field, value):
        left = {"ct": {"key": "state"}} if field == "state" else {"meta": {"key": field}}
        return {"match": {"left": left, "op": "==", "right": {"set": value} if isinstance(value, list) else value}}

    def firewall(self, split_bridges=False):
        entries = []
        for name in ("input", "forward"):
            entries.append({"chain": {"family": "inet", "table": "agentharbor_egress", "name": name,
                                      "hook": name, "type": "filter", "policy": "accept", "prio": -10}})
            groups = ["br-ah-public", "br-ah-ai"] if split_bridges else [["br-ah-public", "br-ah-ai"]]
            def rule(expr):
                return {"rule": {"family": "inet", "table": "agentharbor_egress", "chain": name, "expr": expr}}
            for group in groups:
                entries.append(rule([self.match("iifname", group), self.match("state", ["established", "related"]), {"accept": None}]))
            if name == "forward":
                entries.append(rule([self.match("iifname", "br-ah-public"), self.match("oifname", "br-ah-public"), {"accept": None}]))
            for group in groups:
                entries.append(rule([self.match("iifname", group), {"counter": {}}, {"drop": None}]))
        return {"nftables": entries}

    def test_secure_runtime(self):
        self.assertEqual(runtime_problems(self.base()), [])

    def test_docker_requires_and_waits_for_both_firewalls(self):
        valid = "Requires=docker.socket agentharbor-egress.service agentharbor-host-firewall.service\nAfter=network.target agentharbor-host-firewall.service agentharbor-egress.service\n"
        self.assertTrue(docker_firewall_order_valid(valid))
        for invalid in (valid.replace("agentharbor-host-firewall.service", ""),
                        valid.replace("Requires=", "Wants="),
                        valid.replace("After=network.target agentharbor-host-firewall.service", "After=network.target"),
                        valid + "Requires=agentharbor-egress.service\n",
                        valid.replace("agentharbor-host-firewall.service", "agentharbor-host-firewall.service-extra")):
            self.assertFalse(docker_firewall_order_valid(invalid))

    def test_dns_inheritance_fails(self):
        c = self.base(); c["dns"] = []
        self.assertTrue(any("DNS override" in x for x in runtime_problems(c)))

    def test_root_and_socket_mount_fail(self):
        c = self.base(); c["user"] = "0:0"; c["mounts"] = [{"Source": "/var/run/docker.sock", "Destination": "/sock", "RW": False}]
        self.assertGreaterEqual(len(runtime_problems(c)), 2)

    def test_dns_nxdomain_is_not_denial(self):
        self.assertFalse(dns_denied({"rcode": 3, "answers": 0}))
        self.assertFalse(dns_denied({"rcode": 0, "answers": 1}))
        self.assertTrue(dns_denied({"rcode": 2, "answers": 0}))

    def test_firewall_requires_both_chains(self):
        self.assertTrue(firewall_problems({"nftables": []}, "br-ah-public", "br-ah-ai"))

    def test_firewall_accepts_semantically_equivalent_rules(self):
        for split in (False, True):
            self.assertEqual(firewall_problems(self.firewall(split), "br-ah-public", "br-ah-ai"), [])

    def test_firewall_rejects_ai_escape_and_cross_bridge(self):
        for expr in ([self.match("iifname", "br-ah-ai"), {"accept": None}],
                     [self.match("iifname", "br-ah-public"), self.match("oifname", "br-ah-ai"), {"accept": None}]):
            doc = self.firewall()
            doc["nftables"].insert(0, {"rule": {"family": "inet", "table": "agentharbor_egress", "chain": "forward", "expr": expr}})
            self.assertTrue(firewall_problems(doc, "br-ah-public", "br-ah-ai"))

    def test_firewall_rejects_unknown_expressions(self):
        doc = self.firewall()
        doc["nftables"][1]["rule"]["expr"].insert(0, {"jump": {"target": "unreviewed"}})
        self.assertTrue(firewall_problems(doc, "br-ah-public", "br-ah-ai"))

    def test_readonly_evidence_mount_required(self):
        c = self.base(); c["service"] = "control"
        c["mounts"] += [{"Type": "volume", "Destination": "/ai-data", "RW": False},
                        {"Type": "bind", "Destination": "/scenario", "RW": False}]
        self.assertEqual(runtime_problems(c), [])
        c["mounts"][1]["RW"] = True
        self.assertTrue(runtime_problems(c))

    def test_refused_connection_is_inconclusive(self):
        self.assertFalse(tcp_denied({"error": "socket", "errno": errno.ECONNREFUSED}))
        self.assertFalse(tcp_denied({"connected": True}))
        self.assertTrue(tcp_denied({"error": "socket", "errno": None}))

    def test_volume_relationships(self):
        services = {}
        for service, required in MOUNTS.items():
            mounts = []
            for destination, (kind, writable) in required.items():
                m = {"Type": kind, "Destination": destination, "RW": writable}
                if kind == "volume":
                    m["Name"] = "ai-data" if service == "aidecoy" or destination == "/ai-data" else service + "-data"
                else:
                    m["Source"] = os.path.join("/compiled", "gateway.json") if service == "aidecoy" else "/compiled"
                mounts.append(m)
            services[service] = {"mounts": mounts}
        self.assertEqual(mount_relationship_problems(services), [])
        services["sensor"]["mounts"][0]["Name"] = "control-data"
        self.assertTrue(mount_relationship_problems(services))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default="agentharbor-production")
    parser.add_argument("--bridge", default="br-ah-public")
    parser.add_argument("--ai-bridge", default="br-ah-ai")
    parser.add_argument("--python", default="/usr/bin/python3", help="host Python used inside network namespaces")
    parser.add_argument("--egress-ipv4", default="1.1.1.1", help="literal IP of a known live TCP/443 endpoint")
    parser.add_argument("--egress-ipv6", default="2606:4700:4700::1111", help="literal IPv6 of a known live TCP/443 endpoint")
    parser.add_argument("--host-probe-port", type=int, default=22)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(GateTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if args.bridge == args.ai_bridge:
        parser.error("public and AI bridges must be distinct")
    ipaddress.IPv4Address(args.egress_ipv4)
    ipaddress.IPv6Address(args.egress_ipv6)
    gate = Gate(args)
    error = None
    try:
        gate.execute()
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        error = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
        gate.check("execution-complete", False, error)
    passed = bool(gate.checks) and all(x["passed"] for x in gate.checks)
    print(json.dumps({"passed": passed, "checks": gate.checks,
                      "limits": ["No production credentials or environment files read.",
                                 "No external-port reachability, reboot, restore or end-to-end evidence test is implied.",
                                 "DNS failure alone cannot prove absence of all covert channels; requires the configuration and firewall gates too."]}, indent=2))
    return 0 if passed else (2 if error else 1)


if __name__ == "__main__":
    raise SystemExit(main())
