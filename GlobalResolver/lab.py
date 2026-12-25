"""Route 53 Global Resolver lab (CloudDeepDive): one resolver, two ways in.

  public : Global Resolver gr-demo (us-east-1 + us-east-2, public anycast IPs), 3 private hosted zones, domain list
           blocked-sites, views office / contractors / remote-users, DoH access sources by IP, one access token.
  cwan   : Cloud WAN core network (policy 2026.10, edges us-east-1/us-east-2/us-west-2, segment corp), core network
           endpoint 10.250.0.53 (scope ALL), access source "segment corp -> office view" (Do53).
  branch : West Coast branch = VPC 10.60.0.0/16 in us-west-2 with a VPN router (Ubuntu, strongSwan + FRR BGP),
           Site-to-Site VPN (no target gateway) attached to the core network in us-west-2 (segment corp), one client.

Everything is tagged Project=gr-demo and recorded in state.json (keep it private: it holds the access token and the
VPN pre-shared keys). Teardown deletes only what's recorded, then verifies nothing tagged Project=gr-demo is left.
Existing / untagged resources are never touched.

THIS LAB COSTS MONEY EVERY HOUR IT RUNS. Delete it the same day: python3 lab.py down --profile P --account ID

usage (from this folder; every command takes --profile <aws-cli-profile> --account <12-digit account id>):
  python3 lab.py plan
  python3 lab.py up-public --office-cidr A.B.C.D/32 --contractor-cidr E.F.G.H/32
  python3 lab.py set-ips   --office-cidr ... --contractor-cidr ...   (re-point the IP access sources)
  python3 lab.py up-cwan
  python3 lab.py up-branch          (stops after the VPC if VPC Block Public Access is on: add an exclusion, then --continue)
  python3 lab.py up-branch --continue
  python3 lab.py status | test-cmds | down | verify
"""
import argparse
import datetime
import json
import os
import secrets
import sys
import time
import xml.etree.ElementTree as ET

import boto3
from botocore.exceptions import ClientError

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "state.json")
PROFILE = None                             # set from --profile
ACCOUNT = None                             # set from --account: every write refuses any other account
PROJECT = "gr-demo"
TAG = [{"Key": "Project", "Value": PROJECT}]
TAGMAP = {"Project": PROJECT}
GR_REGIONS = ["us-east-1", "us-east-2"]
EDGES = ["us-east-1", "us-east-2", "us-west-2"]
ALL_REGIONS = ["us-east-1", "us-east-2", "us-west-2"]
RES_IP = "10.250.0.53"
ZONES = {   # key: (zone name, record, ip)
    "corp": ("corp.example.internal", "app", "10.20.1.10"),
    "vendor": ("vendor.example.internal", "portal", "10.30.1.10"),
    "excom": ("example.com", "app", "10.20.1.10"),          # a private zone with the same name as a public domain
}
BLOCKED = ["blocked.example.net", "malware-test.example.net", "tracker.example.net"]
VIEWS = {   # view: (zones, has block rule)
    "office": (["corp", "excom"], True),
    "contractors": (["vendor"], False),
    "remote-users": (["corp"], True),
}
BRANCH = {"cidr": "10.60.0.0/16", "pub": "10.60.0.0/24", "priv": "10.60.1.0/24", "router_ip": "10.60.0.10",
          "client_ip": "10.60.1.10", "asn": 65060, "region": "us-west-2", "az_id": "usw2-az1",
          "inside": ["169.254.60.0/30", "169.254.60.4/30"]}
POLICY = {
    "version": "2026.10",
    "core-network-configuration": {"asn-ranges": ["64512-64520"], "edge-locations": [{"location": r} for r in EDGES]},
    "segments": [{"name": "corp", "require-attachment-acceptance": False}],
    "attachment-policies": [{"rule-number": 100, "condition-logic": "or",
                             "conditions": [{"type": "tag-value", "operator": "equals", "key": "segment", "value": "corp"}],
                             "action": {"association-method": "constant", "segment": "corp"}}],
}

SES = None                                 # created in main() from --profile
st = json.load(open(STATE)) if os.path.exists(STATE) else {}


# ------------------------------------------------------------------ helpers
def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def save():
    json.dump(st, open(STATE, "w"), indent=2, default=str)
    os.chmod(STATE, 0o600)                 # holds the access token value and VPN pre-shared keys


def c(svc, region="us-east-1"):
    return SES.client(svc, region_name=region)


def gr():
    return c("route53globalresolver", "us-east-2")      # control plane: us-east-2 only


def nm():
    return c("networkmanager", "us-west-2")             # Network Manager API home Region


def account():
    return c("sts").get_caller_identity()["Account"]


def guard():
    """Every write path starts here: the profile must resolve to the account you passed with --account."""
    a = account()
    if a != ACCOUNT:
        raise SystemExit(f"REFUSING: profile {PROFILE} resolves to an account ending {a[-4:]}, not the --account you gave")
    log(f"account ...{a[-4:]} OK")
    return a


def tags(name, rtype):
    return [{"ResourceType": rtype, "Tags": TAG + [{"Key": "Name", "Value": name}]}]


def ignore(fn, *a, **k):
    try:
        return fn(*a, **k)
    except ClientError as e:
        log("  (ignored)", e.response["Error"]["Code"], e.response["Error"]["Message"][:110])


def wait(fn, ok, what, timeout=3600, every=15):
    t0, v = time.time(), None
    while time.time() - t0 < timeout:
        v = fn()
        if v in ok:
            return v
        if v in ("FAILED", "REJECTED", "CREATE_FAILED"):
            raise SystemExit(f"{what}: {v}")
        time.sleep(every)
    raise SystemExit(f"{what}: timeout ({v})")


def gone(fn, **k):
    for _ in range(120):
        try:
            fn(**k)
        except ClientError as ex:
            code = ex.response["Error"]["Code"]
            if code in ("ResourceNotFoundException", "NotFoundException", "ValidationException") or "not found" in str(ex).lower():
                return
        time.sleep(15)


def az_name(ec2, az_id):
    for z in ec2.describe_availability_zones()["AvailabilityZones"]:
        if z["ZoneId"] == az_id:
            return z["ZoneName"]
    raise SystemExit(f"{az_id} not found")


def ssm_profile(region):
    """One SSM instance profile (IAM is global); recorded for teardown."""
    name = f"{PROJECT}-ssm"
    if "iam_ssm" not in st:
        iam = c("iam")
        iam.create_role(RoleName=name, Tags=TAG, AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                   "Action": "sts:AssumeRole"}]}))
        iam.attach_role_policy(RoleName=name, PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore")
        iam.create_instance_profile(InstanceProfileName=name, Tags=TAG)
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
        st["iam_ssm"] = name
        save()
        time.sleep(12)
    return name


def run_ssm(region, iid, cmd, timeout=300):
    ssm = c("ssm", region)
    cid = ssm.send_command(InstanceIds=[iid], DocumentName="AWS-RunShellScript",
                           Parameters={"commands": [cmd], "executionTimeout": [str(timeout)]})["Command"]["CommandId"]
    t0 = time.time()
    while time.time() - t0 < timeout + 60:
        time.sleep(3)
        try:
            inv = ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
        except ClientError:
            continue
        if inv["Status"] not in ("Pending", "InProgress", "Delayed"):
            return (inv["StandardOutputContent"] + inv["StandardErrorContent"]).strip()
    return "TIMEOUT waiting for SSM"


def wait_ssm(region, ids, timeout=1200):
    ssm = c("ssm", region)
    t0 = time.time()
    while time.time() - t0 < timeout:
        info = ssm.describe_instance_information(Filters=[{"Key": "InstanceIds", "Values": ids}])["InstanceInformationList"]
        if len([x for x in info if x["PingStatus"] == "Online"]) == len(ids):
            return
        time.sleep(10)
    raise SystemExit("SSM agents not online (if VPC Block Public Access is on: is the exclusion in place for the branch VPC?)")


# ------------------------------------------------------------------ plan
def plan():
    a = account()
    print(f"""
Route 53 Global Resolver lab (CloudDeepDive). Account ...{a[-4:]} ({'OK' if a == ACCOUNT else 'NOT the --account you gave: writes will refuse'}).
Everything tagged Project={PROJECT}. Nothing existing is touched.

up-public  (control plane us-east-2; resolver runs in {', '.join(GR_REGIONS)})
  - Global Resolver gr-demo: public IPs ENABLED_RESERVED, IPv4, query logs aggregated in us-east-1
  - holder VPC 10.99.0.0/16 in us-east-1 (no subnets, no IGW): only so private hosted zones can exist
  - private hosted zones: {', '.join(f'{z[0]} ({z[1]} -> {z[2]})' for z in ZONES.values())}
  - domain list blocked-sites: {', '.join(BLOCKED)}
  - views: office (corp + example.com, block rule, access source office IP /32 DoH)
           contractors (vendor, access source contractor IP /32 DoH)
           remote-users (corp, block rule, access token remote-laptop 30 days; token kept in state.json only)
up-cwan    (Network Manager, us-west-2 API)
  - global network + core network, policy 2026.10, edges {', '.join(EDGES)}, segment corp (tag segment=corp)
  - core network endpoint {RES_IP} (region scope ALL) + access source: segment corp -> office view (Do53)
up-branch  (us-west-2)
  - VPC {BRANCH['cidr']}: public subnet {BRANCH['pub']} (VPN router {BRANCH['router_ip']}, EIP), private subnet {BRANCH['priv']}
    (client {BRANCH['client_ip']}), SSM interface endpoints + S3 gateway endpoint
  - if VPC Block Public Access is on in your account: STOP, you add an exclusion for that VPC only, then --continue
  - customer gateway (EIP, ASN {BRANCH['asn']}), Site-to-Site VPN with no target gateway (BGP, 2 tunnels),
    Cloud WAN Site-to-Site VPN attachment in us-west-2 tagged segment=corp
  - router: Ubuntu 24.04 arm64 t4g.small, strongSwan (route-based VTI) + FRR BGP, source/dest check off
  - client: Amazon Linux 2023 t4g.micro, route {RES_IP.rsplit('.', 1)[0]}.0/24 -> router

COST: billed by the hour from the moment it is created (Global Resolver, Cloud WAN core network edges,
  VPN connection + attachment, VPC endpoints, EC2, Elastic IP). Check the AWS pricing pages; run `down` the same day.
Deployment time (our run): resolver ~1-11 min, core network edges ~20-30 min, core network endpoint ~11-12 min.
""")


# ------------------------------------------------------------------ up-public
def zones():
    e1, r53 = c("ec2", "us-east-1"), c("route53")
    if "holder_vpc" not in st:
        st["holder_vpc"] = e1.create_vpc(CidrBlock="10.99.0.0/16", TagSpecifications=tags(f"{PROJECT}-zone-holder", "vpc"))["Vpc"]["VpcId"]
        save()
    st.setdefault("zones", {})
    for key, (zn, rec, ip) in ZONES.items():
        if key in st["zones"]:
            continue
        z = r53.create_hosted_zone(Name=zn, CallerReference=f"{PROJECT}-{key}-{int(time.time())}",
                                   VPC={"VPCRegion": "us-east-1", "VPCId": st["holder_vpc"]},
                                   HostedZoneConfig={"Comment": PROJECT, "PrivateZone": True})["HostedZone"]["Id"].split("/")[-1]
        st["zones"][key] = z
        save()
        r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=z, AddTags=TAG)
        r53.change_resource_record_sets(HostedZoneId=z, ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": {
            "Name": f"{rec}.{zn}", "Type": "A", "TTL": 30, "ResourceRecords": [{"Value": ip}]}}]})
        log("zone", zn, z)


def resolver():
    g = gr()
    if "gr" not in st:
        r = g.create_global_resolver(name=PROJECT, regions=GR_REGIONS, publicIpStatus="ENABLED_RESERVED", ipAddressType="IPV4",
                                     observabilityRegion="us-east-1", description="CloudDeepDive Global Resolver lab", tags=TAGMAP)
        st["gr"], st["gr_arn"] = r["id"], r["arn"]
        save()
        log("global resolver", r["id"])
    wait(lambda: g.get_global_resolver(globalResolverId=st["gr"])["status"], ("OPERATIONAL",), "global resolver", every=20)
    d = g.get_global_resolver(globalResolverId=st["gr"])
    st["gr_ipv4"], st["gr_dns"] = d.get("ipv4Addresses", []), d.get("dnsName")
    save()
    log("resolver OPERATIONAL; anycast IPv4:", st["gr_ipv4"], "dnsName:", st["gr_dns"])


def domain_list():
    g = gr()
    if "dlist" not in st:
        st["dlist"] = g.create_firewall_domain_list(globalResolverId=st["gr"], name="blocked-sites",
                                                    description="test domains we block", tags=TAGMAP)["id"]
        save()
    if not st.get("dlist_added"):
        wait(lambda: g.get_firewall_domain_list(firewallDomainListId=st["dlist"])["status"], ("OPERATIONAL",), "domain list", every=10)
        g.update_firewall_domains(firewallDomainListId=st["dlist"], operation="ADD", domains=BLOCKED)
        st["dlist_added"] = True
        save()
        wait(lambda: g.get_firewall_domain_list(firewallDomainListId=st["dlist"])["status"], ("OPERATIONAL",), "domain list update", every=10)
    log("domain list blocked-sites", st["dlist"])


def views():
    g = gr()
    st.setdefault("views", {})
    st.setdefault("assoc", {})
    st.setdefault("rules", {})
    for v in VIEWS:
        if v not in st["views"]:
            r = g.create_dns_view(globalResolverId=st["gr"], name=v, dnssecValidation="ENABLED", ednsClientSubnet="ENABLED",
                                  firewallRulesFailOpen="DISABLED", tags=TAGMAP)
            st["views"][v] = {"id": r["id"], "arn": r["arn"]}
            save()
            log("view", v, r["id"])
    for v, (zks, block) in VIEWS.items():
        vid, varn = st["views"][v]["id"], st["views"][v]["arn"]
        wait(lambda: g.get_dns_view(dnsViewId=vid)["status"], ("OPERATIONAL", "ENABLED"), f"view {v}", every=10)
        for zk in zks:
            k = f"{v}:{zk}"
            if k not in st["assoc"]:
                a = g.associate_hosted_zone(hostedZoneId=st["zones"][zk], resourceArn=varn, name=f"{v}-{zk}")
                st["assoc"][k] = a.get("id")
                save()
                log("zone association", k, a.get("status"))
        if block and v not in st["rules"]:
            r = g.create_firewall_rule(dnsViewId=vid, name="block-bad-sites", action="BLOCK", blockResponse="NXDOMAIN",
                                       firewallDomainListId=st["dlist"], priority=10, description="blocked-sites -> doesn't exist")
            st["rules"][v] = r["id"]
            save()
            log("firewall rule", v, r["id"])


def access(office_cidr, contractor_cidr):
    """IP access sources (DoH). Re-running with new CIDRs replaces them (recording-day IPs)."""
    g = gr()
    st.setdefault("access", {})
    for v, cidr in (("office", office_cidr), ("contractors", contractor_cidr)):
        if not cidr:
            continue
        cur = st["access"].get(v)
        if cur and cur["cidr"] == cidr:
            continue
        if cur:
            ignore(g.delete_access_source, accessSourceId=cur["id"])
            log("replaced old access source on", v)
        a = g.create_access_source(dnsViewId=st["views"][v]["id"], ipAddressType="IPV4", cidr=cidr, protocol="DOH",
                                   name=f"{'office' if v == 'office' else 'contractor'}-ip", tags=TAGMAP)
        st["access"][v] = {"id": a["id"], "cidr": cidr}
        save()
        log("access source", v, "(IP not printed)", a.get("status"))


def token():
    g = gr()
    if "token" not in st:
        exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
        t = g.create_access_token(dnsViewId=st["views"]["remote-users"]["id"], name="remote-laptop", expiresAt=exp, tags=TAGMAP)
        st["token"] = {"id": t["id"], "value": t.get("value")}
        if not st["token"]["value"]:
            wait(lambda: g.get_access_token(accessTokenId=t["id"])["status"], ("OPERATIONAL", "ENABLED", "ACTIVE"), "token", every=10)
            st["token"]["value"] = g.get_access_token(accessTokenId=t["id"]).get("value")
        save()
        log("access token remote-laptop created (value stored in state.json only, never printed)")


def up_public(a):
    guard()
    if not a.office_cidr or not a.contractor_cidr:
        raise SystemExit("need --office-cidr and --contractor-cidr (e.g. your home IP /32 and a phone-hotspot IP /32)")
    zones()
    resolver()
    domain_list()
    views()
    access(a.office_cidr, a.contractor_cidr)
    token()
    log("UP-PUBLIC done. anycast IPv4:", st["gr_ipv4"], "| DoH hostname:", st["gr_dns"])


def set_ips(a):
    guard()
    access(a.office_cidr, a.contractor_cidr)


# ------------------------------------------------------------------ up-cwan
def core_network():
    n = nm()
    if "gn" not in st:
        st["gn"] = n.create_global_network(Description=PROJECT, Tags=TAG)["GlobalNetwork"]["GlobalNetworkId"]
        save()
    if "cn" not in st:
        cn = n.create_core_network(GlobalNetworkId=st["gn"], Description=PROJECT, Tags=TAG, PolicyDocument=json.dumps(POLICY))["CoreNetwork"]
        st["cn"], st["cn_arn"] = cn["CoreNetworkId"], cn["CoreNetworkArn"]
        save()
    log("core network", st["cn"])
    for _ in range(180):
        try:
            pol = n.get_core_network_policy(CoreNetworkId=st["cn"])["CoreNetworkPolicy"]
        except ClientError as ex:
            log("policy not ready yet:", ex.response["Error"]["Code"])
            time.sleep(20)
            continue
        cs = pol.get("ChangeSetState")
        if cs == "READY_TO_EXECUTE":
            n.execute_core_network_change_set(CoreNetworkId=st["cn"], PolicyVersionId=pol["PolicyVersionId"])
            log("executing policy version", pol["PolicyVersionId"])
        if cs == "FAILED_GENERATION":
            raise SystemExit("policy failed: " + json.dumps(pol.get("PolicyErrors"), default=str))
        if cs == "EXECUTION_SUCCEEDED" or pol.get("Alias") == "LIVE":
            break
        time.sleep(20)
    wait(lambda: n.get_core_network(CoreNetworkId=st["cn"])["CoreNetwork"]["State"], ("AVAILABLE",), "core network", every=30)
    edges = n.get_core_network(CoreNetworkId=st["cn"])["CoreNetwork"].get("Edges", [])
    st["edge_asn"] = {e["EdgeLocation"]: e.get("Asn") for e in edges}
    save()
    log("core network AVAILABLE, edges:", st["edge_asn"])


def endpoint():
    g = gr()
    if "cne" not in st:
        r = g.create_core_network_endpoint(globalResolverId=st["gr"], coreNetworkArn=st["cn_arn"], name=f"{PROJECT}-cne",
                                           ipAddresses=[{"ipv4Address": RES_IP, "dnsLabel": "grdemo", "regionScope": "ALL"}],
                                           tags=TAGMAP)
        st["cne"] = r["id"]
        save()
        log("core network endpoint", r["id"])
    wait(lambda: g.get_core_network_endpoint(coreNetworkEndpointId=st["cne"])["status"], ("OPERATIONAL",), "core network endpoint", every=30)
    if "access_seg" not in st:
        a = g.create_access_source(dnsViewId=st["views"]["office"]["id"], ipAddressType="NONE", coreNetworkEndpointId=st["cne"],
                                   segment="corp", protocol="DO53", name="segment-corp", tags=TAGMAP)
        st["access_seg"] = a["id"]
        save()
        log("access source: segment corp -> office view", a.get("status"))


def up_cwan(a):
    guard()
    if "gr" not in st:
        raise SystemExit("run up-public first")
    core_network()
    endpoint()
    log("UP-CWAN done")


# ------------------------------------------------------------------ up-branch
def branch_vpc():
    R = BRANCH["region"]
    e = c("ec2", R)
    b = st.setdefault("branch", {})
    if "vpc" in b:
        return b
    az = az_name(e, BRANCH["az_id"])
    b["vpc"] = e.create_vpc(CidrBlock=BRANCH["cidr"], TagSpecifications=tags(f"{PROJECT}-branch", "vpc"))["Vpc"]["VpcId"]
    save()
    e.get_waiter("vpc_available").wait(VpcIds=[b["vpc"]])
    e.modify_vpc_attribute(VpcId=b["vpc"], EnableDnsSupport={"Value": True})
    e.modify_vpc_attribute(VpcId=b["vpc"], EnableDnsHostnames={"Value": True})
    b["igw"] = e.create_internet_gateway(TagSpecifications=tags(f"{PROJECT}-branch", "internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    save()
    e.attach_internet_gateway(InternetGatewayId=b["igw"], VpcId=b["vpc"])
    b["rt_pub"] = e.create_route_table(VpcId=b["vpc"], TagSpecifications=tags(f"{PROJECT}-branch-public", "route-table"))["RouteTable"]["RouteTableId"]
    b["rt_priv"] = e.create_route_table(VpcId=b["vpc"], TagSpecifications=tags(f"{PROJECT}-branch-private", "route-table"))["RouteTable"]["RouteTableId"]
    save()
    e.create_route(RouteTableId=b["rt_pub"], DestinationCidrBlock="0.0.0.0/0", GatewayId=b["igw"])
    b["sub_pub"] = e.create_subnet(VpcId=b["vpc"], CidrBlock=BRANCH["pub"], AvailabilityZone=az,
                                   TagSpecifications=tags(f"{PROJECT}-branch-public", "subnet"))["Subnet"]["SubnetId"]
    b["sub_priv"] = e.create_subnet(VpcId=b["vpc"], CidrBlock=BRANCH["priv"], AvailabilityZone=az,
                                    TagSpecifications=tags(f"{PROJECT}-branch-private", "subnet"))["Subnet"]["SubnetId"]
    save()
    e.associate_route_table(RouteTableId=b["rt_pub"], SubnetId=b["sub_pub"])
    e.associate_route_table(RouteTableId=b["rt_priv"], SubnetId=b["sub_priv"])

    def sg(key, name, ingress):
        g = e.create_security_group(GroupName=name, Description=name, VpcId=b["vpc"], TagSpecifications=tags(name, "security-group"))["GroupId"]
        b.setdefault("sgs", {})[key] = g
        save()
        if ingress:
            e.authorize_security_group_ingress(GroupId=g, IpPermissions=ingress)
        return g
    sg("router", f"{PROJECT}-router", [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": BRANCH["cidr"]}]}])   # IPsec peers added later
    sg("client", f"{PROJECT}-client", [])
    ep = sg("ep", f"{PROJECT}-ssm-endpoints", [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": BRANCH["cidr"]}]}])
    b["vpce"] = []
    for svc in ("ssm", "ssmmessages", "ec2messages"):
        r = e.create_vpc_endpoint(VpcEndpointType="Interface", VpcId=b["vpc"], ServiceName=f"com.amazonaws.{R}.{svc}",
                                  SubnetIds=[b["sub_priv"]], SecurityGroupIds=[ep], PrivateDnsEnabled=True,
                                  TagSpecifications=tags(f"{PROJECT}-{svc}", "vpc-endpoint"))
        b["vpce"].append(r["VpcEndpoint"]["VpcEndpointId"])
        save()
    r = e.create_vpc_endpoint(VpcEndpointType="Gateway", VpcId=b["vpc"], ServiceName=f"com.amazonaws.{R}.s3", RouteTableIds=[b["rt_priv"]],
                              TagSpecifications=tags(f"{PROJECT}-s3", "vpc-endpoint"))     # dnf repos for the AL2023 client
    b["vpce"].append(r["VpcEndpoint"]["VpcEndpointId"])
    save()
    log("branch VPC", b["vpc"])
    return b


def bpa_excluded(vpc_id):
    e = c("ec2", BRANCH["region"])
    for x in e.describe_vpc_block_public_access_exclusions(MaxResults=100).get("VpcBlockPublicAccessExclusions", []):
        if x.get("ResourceArn", "").endswith(f"vpc/{vpc_id}") and x.get("State", "").endswith("complete") and "delete" not in x.get("State", ""):
            return x.get("InternetGatewayExclusionMode")
    return None


def instance(key, name, subnet, ip, sg, ami_param, itype, user_data=""):
    R = BRANCH["region"]
    b = st["branch"]
    if key in b.get("instances", {}):
        return b["instances"][key]
    e = c("ec2", R)
    ami = c("ssm", R).get_parameter(Name=ami_param)["Parameter"]["Value"]
    prof = ssm_profile(R)
    for attempt in range(6):
        try:
            i = e.run_instances(ImageId=ami, InstanceType=itype, MinCount=1, MaxCount=1, IamInstanceProfile={"Name": prof},
                                UserData=user_data, MetadataOptions={"HttpTokens": "required"},
                                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "PrivateIpAddress": ip, "Groups": [sg],
                                                    "AssociatePublicIpAddress": False}],
                                TagSpecifications=tags(name, "instance"))["Instances"][0]["InstanceId"]
            break
        except ClientError as ex:
            if "instance profile" in str(ex).lower() and attempt < 5:
                time.sleep(10)
                continue
            raise
    b.setdefault("instances", {})[key] = i
    save()
    log("instance", name, i)
    return i


ROUTER_UD = """#!/bin/bash
export DEBIAN_FRONTEND=noninteractive
apt-get update -y && apt-get install -y strongswan frr
sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/90-router.conf
echo 'net.ipv4.conf.all.rp_filter=0' >> /etc/sysctl.d/90-router.conf
echo 'net.ipv4.conf.default.rp_filter=0' >> /etc/sysctl.d/90-router.conf
sysctl --system
"""

VTI_SH = r"""#!/bin/bash
# strongSwan leftupdown hook: a route-based (VTI) interface per tunnel. Args: <name> <mark> <local inside/30> <remote inside>
IF=$1; MARK=$2; LOCAL=$3
case "$PLUTO_VERB" in
  up-client)
    ip link add $IF type vti local $PLUTO_ME remote $PLUTO_PEER okey $MARK ikey $MARK 2>/dev/null
    ip addr add $LOCAL dev $IF 2>/dev/null
    ip link set $IF up mtu 1419
    sysctl -w net.ipv4.conf.$IF.disable_policy=1 net.ipv4.conf.$IF.rp_filter=0 >/dev/null
    ;;
  down-client)
    ip link del $IF 2>/dev/null
    ;;
esac
"""


def vpn():
    """Customer gateway + Site-to-Site VPN with no target gateway (Cloud WAN), then the Cloud WAN VPN attachment."""
    R = BRANCH["region"]
    e = c("ec2", R)
    b = st["branch"]
    acct = account()
    if "cgw" not in b:
        b["cgw"] = e.create_customer_gateway(Type="ipsec.1", PublicIp=b["eip"], BgpAsn=BRANCH["asn"],
                                             TagSpecifications=tags(f"{PROJECT}-branch-cgw", "customer-gateway"))["CustomerGateway"]["CustomerGatewayId"]
        save()
    if "vpn" not in b:
        b["psk"] = [secrets.token_hex(16) for _ in range(2)]
        save()
        v = e.create_vpn_connection(CustomerGatewayId=b["cgw"], Type="ipsec.1", TagSpecifications=tags(f"{PROJECT}-branch-vpn", "vpn-connection"),
                                    Options={"StaticRoutesOnly": False, "TunnelInsideIpVersion": "ipv4",
                                             "TunnelOptions": [{"TunnelInsideCidr": BRANCH["inside"][i], "PreSharedKey": b["psk"][i],
                                                                "IKEVersions": [{"Value": "ikev2"}]} for i in range(2)]})["VpnConnection"]
        b["vpn"] = v["VpnConnectionId"]
        save()
        log("VPN connection", b["vpn"])
    wait(lambda: e.describe_vpn_connections(VpnConnectionIds=[b["vpn"]])["VpnConnections"][0]["State"], ("available",), "vpn", every=20)
    if "vpn_att" not in b:
        a = nm().create_site_to_site_vpn_attachment(CoreNetworkId=st["cn"], VpnConnectionArn=f"arn:aws:ec2:{R}:{acct}:vpn-connection/{b['vpn']}",
                                                    Tags=TAG + [{"Key": "segment", "Value": "corp"}, {"Key": "Name", "Value": f"{PROJECT}-branch"}])
        b["vpn_att"] = a["SiteToSiteVpnAttachment"]["Attachment"]["AttachmentId"]
        save()
        log("Cloud WAN Site-to-Site VPN attachment", b["vpn_att"])
    wait(lambda: nm().get_site_to_site_vpn_attachment(AttachmentId=b["vpn_att"])["SiteToSiteVpnAttachment"]["Attachment"]["State"],
         ("AVAILABLE",), "vpn attachment", every=30)
    # tunnel details from the generic customer gateway config (outside IPs, inside addresses, AWS-side ASN)
    v = e.describe_vpn_connections(VpnConnectionIds=[b["vpn"]])["VpnConnections"][0]
    x = ET.fromstring(v["CustomerGatewayConfiguration"])
    tun = []
    for t in x.findall("ipsec_tunnel"):
        tun.append({"aws_outside": t.find("vpn_gateway/tunnel_outside_address/ip_address").text,
                    "aws_inside": t.find("vpn_gateway/tunnel_inside_address/ip_address").text,
                    "cgw_inside": t.find("customer_gateway/tunnel_inside_address/ip_address").text + "/30",
                    "aws_asn": t.find("vpn_gateway/bgp/asn").text})
    b["tunnels"] = tun
    save()
    sgr = b["sgs"]["router"]
    for t in tun:
        ignore(e.authorize_security_group_ingress, GroupId=sgr, IpPermissions=[
            {"IpProtocol": "udp", "FromPort": 500, "ToPort": 500, "IpRanges": [{"CidrIp": t["aws_outside"] + "/32"}]},
            {"IpProtocol": "udp", "FromPort": 4500, "ToPort": 4500, "IpRanges": [{"CidrIp": t["aws_outside"] + "/32"}]},
            {"IpProtocol": "50", "IpRanges": [{"CidrIp": t["aws_outside"] + "/32"}]}])
    log("tunnels:", [(t["aws_inside"], t["aws_asn"]) for t in tun])


def router_config():
    """strongSwan (2 route-based tunnels, IKEv2) + FRR BGP: advertise 10.60.0.0/16, learn the resolver /32 from Cloud WAN."""
    b = st["branch"]
    conns, secrets_, nbrs = [], [], []
    for i, t in enumerate(b["tunnels"], 1):
        conns.append(f"""conn tun{i}
  auto=start
  keyexchange=ikev2
  type=tunnel
  authby=psk
  left=%defaultroute
  leftid={b['eip']}
  right={t['aws_outside']}
  leftsubnet=0.0.0.0/0
  rightsubnet=0.0.0.0/0
  ike=aes128-sha256-modp2048!
  esp=aes128-sha256-modp2048!
  ikelifetime=8h
  lifetime=1h
  dpddelay=10s
  dpdtimeout=30s
  dpdaction=restart
  mark={100 + i}
  leftupdown="/etc/ipsec-vti.sh vti{i} {100 + i} {t['cgw_inside']}"
""")
        secrets_.append(f"{b['eip']} {t['aws_outside']} : PSK \"{b['psk'][i - 1]}\"")
        nbrs.append(t["aws_inside"])
    asn = b["tunnels"][0]["aws_asn"]
    frr = f"""frr defaults traditional
ip route {BRANCH['cidr']} 10.60.0.1
router bgp {BRANCH['asn']}
 no bgp ebgp-requires-policy
""" + "".join(f" neighbor {n} remote-as {asn}\n neighbor {n} timers 10 30\n" for n in nbrs) + f""" address-family ipv4 unicast
  network {BRANCH['cidr']}
 exit-address-family
"""
    cmd = f"""set -e
cloud-init status --wait >/dev/null 2>&1 || true
cat > /etc/ipsec-vti.sh <<'EOF'
{VTI_SH}EOF
chmod +x /etc/ipsec-vti.sh
cat > /etc/ipsec.conf <<'EOF'
config setup
  charondebug="ike 1"
{''.join(conns)}EOF
cat > /etc/ipsec.secrets <<'EOF'
{chr(10).join(secrets_)}
EOF
chmod 600 /etc/ipsec.secrets
grep -q 'install_routes = no' /etc/strongswan.d/charon.conf || sed -i 's/# install_routes = yes/install_routes = no/' /etc/strongswan.d/charon.conf
cat > /etc/frr/frr.conf <<'EOF'
{frr}EOF
systemctl restart frr
systemctl enable --now strongswan-starter 2>/dev/null || systemctl enable --now ipsec
ipsec restart
sleep 20
ipsec status | head -20
vtysh -c 'show ip bgp summary' | tail -6
ip route | grep -E '10.250|vti' || true
"""
    out = run_ssm(BRANCH["region"], b["instances"]["router"], cmd, timeout=240)
    log("router config output (PSKs not echoed):\n" + out[-2000:])


def up_branch(a):
    guard()
    if "cn" not in st:
        raise SystemExit("run up-cwan first")
    b = branch_vpc()
    bpa_mode = c("ec2", BRANCH["region"]).describe_vpc_block_public_access_options()["VpcBlockPublicAccessOptions"].get(
        "InternetGatewayBlockMode", "off")
    if bpa_mode != "off" and not a.cont:
        print(f"""
STOP: the branch VPC is ready: {b['vpc']} (us-west-2, tagged Project={PROJECT}).
Your account has VPC Block Public Access on ({bpa_mode}), so the VPN router can't reach the internet yet.
Add an exclusion for THIS VPC only (this script never changes account safety settings):
  Console: VPC > Block public access (us-west-2) > Exclusions > Create exclusion > VPC {b['vpc']} > Allow bidirectional
  or CLI:  aws ec2 create-vpc-block-public-access-exclusion --region us-west-2 --vpc-id {b['vpc']} \\
             --internet-gateway-exclusion-mode allow-bidirectional --tag-specifications 'ResourceType=vpc-block-public-access-exclusion,Tags=[{{Key=Project,Value={PROJECT}}}]'
Then run:  lab.py up-branch --continue
""")
        return
    if bpa_mode != "off":
        mode = bpa_excluded(b["vpc"])
        if not mode:
            raise SystemExit(f"no active BPA exclusion found for {b['vpc']} yet (it can take a few minutes after creating it)")
        log("BPA exclusion for the branch VPC:", mode)
    R = BRANCH["region"]
    e = c("ec2", R)
    if "eip" not in b:
        r = e.allocate_address(Domain="vpc", TagSpecifications=tags(f"{PROJECT}-router-eip", "elastic-ip"))
        b["eip"], b["eip_alloc"] = r["PublicIp"], r["AllocationId"]
        save()
    rid = instance("router", f"{PROJECT}-vpn-router", b["sub_pub"], BRANCH["router_ip"], b["sgs"]["router"],
                   "/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id", "t4g.small", ROUTER_UD)
    e.get_waiter("instance_running").wait(InstanceIds=[rid])
    if not b.get("eip_assoc"):
        b["eip_assoc"] = e.associate_address(AllocationId=b["eip_alloc"], InstanceId=rid)["AssociationId"]
        e.modify_instance_attribute(InstanceId=rid, SourceDestCheck={"Value": False})
        save()
    cid = instance("client", f"{PROJECT}-branch-client", b["sub_priv"], BRANCH["client_ip"], b["sgs"]["client"],
                   "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64", "t4g.micro")
    e.get_waiter("instance_running").wait(InstanceIds=[cid])
    reni = e.describe_instances(InstanceIds=[rid])["Reservations"][0]["Instances"][0]["NetworkInterfaces"][0]["NetworkInterfaceId"]
    for dst in (f"{RES_IP.rsplit('.', 1)[0]}.0/24",):
        ignore(e.create_route, RouteTableId=b["rt_priv"], DestinationCidrBlock=dst, NetworkInterfaceId=reni)
    vpn()
    wait_ssm(R, [rid, cid])
    router_config()
    out = run_ssm(R, cid, "dnf install -y -q bind-utils >/dev/null 2>&1; dig +short @%s app.corp.example.internal" % RES_IP, timeout=180)
    log("branch client test (app.corp.example.internal):", out[-400:])
    log("UP-BRANCH done")


# ------------------------------------------------------------------ status / test-cmds
def status(a=None):
    g = gr()
    out = {}
    if st.get("gr"):
        d = g.get_global_resolver(globalResolverId=st["gr"])
        out["resolver"] = {"status": d["status"], "regions": d.get("regions"), "ipv4": d.get("ipv4Addresses"), "dns": d.get("dnsName"),
                           "public": d.get("publicIpStatus")}
    for v, x in st.get("views", {}).items():
        out.setdefault("views", {})[v] = g.get_dns_view(dnsViewId=x["id"])["status"]
    if st.get("cne"):
        e = g.get_core_network_endpoint(coreNetworkEndpointId=st["cne"])
        out["core_network_endpoint"] = {"status": e["status"], "availableRegions": e.get("availableRegions")}
    if st.get("cn"):
        out["core_network"] = nm().get_core_network(CoreNetworkId=st["cn"])["CoreNetwork"]["State"]
        try:
            r = nm().get_network_routes(GlobalNetworkId=st["gn"], RouteTableIdentifier={"CoreNetworkSegmentEdge": {
                "CoreNetworkId": st["cn"], "SegmentName": "corp", "EdgeLocation": "us-west-2"}})
            out["corp_routes_us_west_2"] = [(x.get("DestinationCidrBlock"), x.get("Type"), x.get("State")) for x in r.get("NetworkRoutes", [])]
        except ClientError as ex:
            out["corp_routes_us_west_2"] = ex.response["Error"]["Code"]
    if st.get("branch", {}).get("vpn"):
        v = c("ec2", BRANCH["region"]).describe_vpn_connections(VpnConnectionIds=[st["branch"]["vpn"]])["VpnConnections"][0]
        out["vpn_tunnels"] = [(t.get("Status"), t.get("StatusMessage")) for t in v.get("VgwTelemetry", [])]
    print(json.dumps(out, indent=1, default=str))


def test_cmds(a=None):
    if not st.get("gr_dns"):
        raise SystemExit("no resolver in state yet")
    dns, ip1, ip2 = st["gr_dns"], *(st.get("gr_ipv4", []) + ["<ip1>", "<ip2>"])[:2]
    dig = "dig"                            # needs dig 9.18+ for +https (macOS: brew install bind)
    tok = f"$(python3 -c \"import json;print(json.load(open('{STATE}'))['token']['value'])\")"
    print(f"""# All public tests use DoH. dig needs the DoH hostname for TLS: +https @{dns}
# --- your computer on its normal internet = OFFICE (the IP you passed as --office-cidr) ---
curl -s ifconfig.me ; echo                                     # your public IP = the office CIDR
{dig} +https @{dns} app.corp.example.internal +short            # office: corp app -> 10.20.1.10
{dig} +https @{ip1} +tls-hostname={dns} app.corp.example.internal +short   # same, first anycast IP
{dig} +https @{ip2} +tls-hostname={dns} app.corp.example.internal +short   # same, second anycast IP
{dig} +https @{dns} aws.amazon.com +short                       # public name resolves for every view
{dig} +https @{dns} blocked.example.net                         # blocked by the rule -> NXDOMAIN
{dig} +https @{dns} portal.vendor.example.internal              # vendor zone isn't in the office view -> NXDOMAIN
{dig} +https @{dns} www.example.com                             # private zone example.com owns the name -> NXDOMAIN
{dig} +https @{dns} app.example.com +short                      # record in that private zone -> 10.20.1.10
# --- your computer on a phone hotspot = CONTRACTOR (run set-ips first if the IP changed) ---
curl -s ifconfig.me ; echo                                     # your public IP = the contractor CIDR
{dig} +https @{dns} portal.vendor.example.internal +short       # contractor: vendor portal -> 10.30.1.10
{dig} +https @{dns} app.corp.example.internal                   # contractor can't see corp -> NXDOMAIN
# --- AWS CloudShell = REMOTE USER (IP not in any view) --------------------------------
# copy the token from state.json into CloudShell as TOKEN=... (keep it secret); then:
curl -s ifconfig.me ; echo
curl -s -H 'accept: application/dns-json' "https://{dns}/dns-query?token=$TOKEN&name=app.corp.example.internal&type=A"   # remote user with token (JSON, if supported)
python3 - <<'EOF'   # remote user with and without token, RFC 8484 wire format
import base64,os,struct,urllib.request
def q(n):
    p=struct.pack('>HHHHHH',0,0x0100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in n.split('.'))+b'\\0'+struct.pack('>HH',1,1)
    return base64.urlsafe_b64encode(p).rstrip(b'=').decode()
for tok in (os.environ.get('TOKEN',''),''):
    u='https://{dns}/dns-query?'+('token='+tok+'&' if tok else '')+'dns='+q('app.corp.example.internal')
    try:
        r=urllib.request.urlopen(urllib.request.Request(u,headers={{'accept':'application/dns-message'}}),timeout=5).read()
        print('with token' if tok else 'no token  ','rcode',r[3]&15,'answers',struct.unpack('>H',r[6:8])[0], '.'.join(map(str,r[-4:])) if struct.unpack('>H',r[6:8])[0] else '')
    except Exception as e: print('error',e)
EOF
# (local alternative, token read from state at run time, never echoed):
#   TOKEN={tok} ; {dig} +https @{dns} +https=/dns-query?token=$TOKEN app.corp.example.internal +short
# --- branch client over Cloud WAN (via SSM, Do53 to the private IP) -------------------
#   lab.py status   (shows corp route table incl. {RES_IP}/32)
#   aws ssm start-session --region us-west-2 --target {st.get('branch', {}).get('instances', {}).get('client', '<client-id>')} --profile {PROFILE}
dig @{RES_IP} app.corp.example.internal +short                 # branch over Cloud WAN -> 10.20.1.10
dig @{RES_IP} blocked.example.net                              # -> NXDOMAIN
dig @{RES_IP} portal.vendor.example.internal                   # -> NXDOMAIN
# router: vtysh -c 'show ip bgp' | grep 10.250   (the /32 learned over the VPN)
""")


# ------------------------------------------------------------------ down
def down(a=None):
    guard()
    g, n = gr(), nm()
    for v, rid in st.get("rules", {}).items():
        ignore(g.delete_firewall_rule, firewallRuleId=rid)
    if st.get("token"):
        ignore(g.delete_access_token, accessTokenId=st["token"]["id"])
    for v, x in st.get("access", {}).items():
        ignore(g.delete_access_source, accessSourceId=x["id"])
    if st.get("access_seg"):
        ignore(g.delete_access_source, accessSourceId=st["access_seg"])
    for k in st.get("assoc", {}):
        v, zk = k.split(":")
        ignore(g.disassociate_hosted_zone, hostedZoneId=st["zones"][zk], resourceArn=st["views"][v]["arn"])
    time.sleep(15)
    if st.get("dlist"):
        ignore(g.delete_firewall_domain_list, firewallDomainListId=st["dlist"])
    for v, x in st.get("views", {}).items():
        ignore(g.delete_dns_view, dnsViewId=x["id"])
    if st.get("cne"):
        ignore(g.delete_core_network_endpoint, coreNetworkEndpointId=st["cne"])
        gone(g.get_core_network_endpoint, coreNetworkEndpointId=st["cne"])
        log("core network endpoint deleted")
    for v, x in st.get("views", {}).items():
        ignore(g.delete_dns_view, dnsViewId=x["id"])
    if st.get("gr"):
        ignore(g.delete_global_resolver, globalResolverId=st["gr"])
        gone(g.get_global_resolver, globalResolverId=st["gr"])
        log("global resolver deleted")
    # branch
    b = st.get("branch", {})
    R = BRANCH["region"]
    e = c("ec2", R)
    if b.get("vpn_att"):
        ignore(n.delete_attachment, AttachmentId=b["vpn_att"])
        gone(n.get_site_to_site_vpn_attachment, AttachmentId=b["vpn_att"])
        log("VPN attachment deleted")
    if b.get("vpn"):
        ignore(e.delete_vpn_connection, VpnConnectionId=b["vpn"])
        for _ in range(60):
            s = e.describe_vpn_connections(VpnConnectionIds=[b["vpn"]])["VpnConnections"][0]["State"]
            if s == "deleted":
                break
            time.sleep(15)
    if b.get("cgw"):
        ignore(e.delete_customer_gateway, CustomerGatewayId=b["cgw"])
    ids = list(b.get("instances", {}).values())
    if ids:
        ignore(e.terminate_instances, InstanceIds=ids)
        ignore(e.get_waiter("instance_terminated").wait, InstanceIds=ids)
    if b.get("eip_alloc"):
        ignore(e.release_address, AllocationId=b["eip_alloc"])
    if b.get("vpce"):
        ignore(e.delete_vpc_endpoints, VpcEndpointIds=b["vpce"])
    if b.get("vpc"):
        for _ in range(40):
            if not e.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [b["vpc"]]}])["NetworkInterfaces"]:
                break
            time.sleep(10)
        for gid in b.get("sgs", {}).values():
            d = ignore(e.describe_security_groups, GroupIds=[gid])
            if d and d["SecurityGroups"][0]["IpPermissions"]:
                ignore(e.revoke_security_group_ingress, GroupId=gid, IpPermissions=d["SecurityGroups"][0]["IpPermissions"])
        for gid in b.get("sgs", {}).values():
            ignore(e.delete_security_group, GroupId=gid)
        for sid in (b.get("sub_pub"), b.get("sub_priv")):
            if sid:
                ignore(e.delete_subnet, SubnetId=sid)
        for rt in (b.get("rt_pub"), b.get("rt_priv")):
            if rt:
                ignore(e.delete_route_table, RouteTableId=rt)
        if b.get("igw"):
            ignore(e.detach_internet_gateway, InternetGatewayId=b["igw"], VpcId=b["vpc"])
            ignore(e.delete_internet_gateway, InternetGatewayId=b["igw"])
        ignore(e.delete_vpc, VpcId=b["vpc"])
        log("branch VPC deleted (if you created a VPC Block Public Access exclusion, delete it in the VPC console;"
            " it's tagged Project=gr-demo if you used the CLI command above)")
    # cloud wan
    if st.get("cn"):
        ignore(n.delete_core_network, CoreNetworkId=st["cn"])
        gone(n.get_core_network, CoreNetworkId=st["cn"])
        log("core network deleted")
    if st.get("gn"):
        for _ in range(120):                       # the core network can take a while to finish deleting
            if ignore(n.delete_global_network, GlobalNetworkId=st["gn"]) is not None:
                break
            time.sleep(15)
    # zones + holder VPC
    r53 = c("route53")
    for key, z in st.get("zones", {}).items():
        zn, rec, ip = ZONES[key]
        ignore(r53.change_resource_record_sets, HostedZoneId=z, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": {
            "Name": f"{rec}.{zn}", "Type": "A", "TTL": 30, "ResourceRecords": [{"Value": ip}]}}]})
        ignore(r53.delete_hosted_zone, Id=z)
    if st.get("holder_vpc"):
        ignore(c("ec2", "us-east-1").delete_vpc, VpcId=st["holder_vpc"])
    # IAM
    iam = c("iam")
    nme = st.get("iam_ssm")
    if nme:
        ignore(iam.remove_role_from_instance_profile, InstanceProfileName=nme, RoleName=nme)
        ignore(iam.delete_instance_profile, InstanceProfileName=nme)
        ignore(iam.detach_role_policy, RoleName=nme, PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore")
        for _ in range(6):
            if ignore(iam.delete_role, RoleName=nme) is not None:
                break
            time.sleep(10)
    verify()
    if os.path.exists(STATE):
        os.rename(STATE, STATE + f".deleted-{int(time.time())}")
    log("DOWN done")


def verify():
    """Nothing tagged Project=gr-demo may remain (EC2/VPC/Route 53/Network Manager via the tagging API, plus the GR API)."""
    left = []
    for r in ALL_REGIONS:
        res = c("resourcegroupstaggingapi", r).get_resources(TagFilters=[{"Key": "Project", "Values": [PROJECT]}])["ResourceTagMappingList"]
        left += [x["ResourceARN"].split(":")[-1] for x in res]
    gl = [x for x in gr().list_global_resolvers().get("globalResolvers", []) if x.get("name") == PROJECT]
    zs = [z for z in c("route53").list_hosted_zones()["HostedZones"] if z["Config"].get("Comment") == PROJECT]
    log("left over (tagged):", left or "none", "| global resolvers:", len(gl), "| hosted zones:", len(zs))
    if left or gl or zs:
        log("NOTE: some resources still exist (deletions can lag a few minutes; the tagging API also lists recently deleted"
            " resources for a while). Re-run `lab.py verify` in 10 minutes.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["plan", "up-public", "set-ips", "up-cwan", "up-branch", "status", "test-cmds", "down", "verify"])
    ap.add_argument("--office-cidr")
    ap.add_argument("--contractor-cidr")
    ap.add_argument("--continue", dest="cont", action="store_true")
    ap.add_argument("--profile", required=True, help="AWS CLI profile for the lab account")
    ap.add_argument("--account", required=True, help="12-digit lab account ID: writes refuse any other account")
    args = ap.parse_args()
    if not (args.account.isdigit() and len(args.account) == 12):
        raise SystemExit("--account must be the 12-digit AWS account ID")
    PROFILE, ACCOUNT = args.profile, args.account
    SES = boto3.Session(profile_name=PROFILE)
    {"plan": lambda a: plan(), "up-public": up_public, "set-ips": set_ips, "up-cwan": up_cwan, "up-branch": up_branch,
     "status": status, "test-cmds": test_cmds, "down": down, "verify": lambda a: verify()}[args.cmd](args)
