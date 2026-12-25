# Route 53 Global Resolver lab: over the internet and over Cloud WAN

> [!WARNING]
> **COST WARNING: this lab bills by the hour from the moment you create it.**
>
> What you pay for while it runs: the Global Resolver (in 2 Regions), 3 Cloud WAN core network edges, a Site-to-Site VPN
> connection and its Cloud WAN attachment, 3 interface VPC endpoints, 2 small EC2 instances and an Elastic IP, plus
> queries and data. The Global Resolver and the Cloud WAN edges are the big items. Check the pricing pages before you start:
> [Route 53 pricing](https://aws.amazon.com/route53/pricing/),
> [Cloud WAN pricing](https://aws.amazon.com/cloud-wan/pricing/),
> [Site-to-Site VPN pricing](https://aws.amazon.com/vpn/pricing/),
> [PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/),
> [EC2 On-Demand pricing](https://aws.amazon.com/ec2/pricing/on-demand/).
>
> **Delete it the same day** with `python3 lab.py down ...` (see [Delete the lab](#delete-the-lab)).
> The public part alone (`up-public`) is enough to try every internet test, so skip `up-cwan` and `up-branch` if you
> don't need the private side.

This is the lab from the CloudDeepDive video **Route 53 Global Resolver** (over the internet and over AWS Cloud WAN):
https://www.youtube.com/@clouddeepdive

It is one Python script using boto3. It creates everything step by step, records what it created in `state.json`,
and deletes exactly that again.

## What it builds

```
            office laptop (your IP)      contractor laptop (hotspot IP)      remote laptop (any IP + token)
                     \                              |                              /
                      \          DNS over HTTPS to the resolver's public anycast IPs
                       v                            v                             v
   +------------------------------------------------------------------------------------------+
   | Global Resolver gr-demo   Regions: us-east-1 + us-east-2                                 |
   |   views: office        zones corp.example.internal + example.com, block rule, office IP  |
   |          contractors   zone  vendor.example.internal, contractor IP                      |
   |          remote-users  zone  corp.example.internal, block rule, access token             |
   |   domain list blocked-sites (used by the block rules)                                    |
   |   core network endpoint 10.250.0.53  (segment corp -> office view)                       |
   +------------------------------------------------^-----------------------------------------+
                                                    | private IP, over Cloud WAN
                 Cloud WAN core network: edges us-east-1, us-east-2, us-west-2, segment corp
                                                    ^
                                                    | Site-to-Site VPN (BGP), attached in us-west-2
             "West Coast branch" VPC 10.60.0.0/16 in us-west-2: VPN router 10.60.0.10 + client 10.60.1.10
```

- **up-public**: the Global Resolver (public IPs, IPv4), three private hosted zones (on a VPC with no subnets that exists
  only so the zones can be created), the `blocked-sites` domain list, three DNS views with their firewall rules, two IP
  access sources (DNS over HTTPS) and one access token (30 days).
- **up-cwan**: a global network and a Cloud WAN core network (one segment, `corp`), then a core network endpoint for the
  resolver on 10.250.0.53, and an access source that maps segment `corp` to the `office` view.
- **up-branch**: a VPC in us-west-2 that plays a branch office. An Ubuntu router (strongSwan + FRR) runs a Site-to-Site
  VPN with BGP to Cloud WAN, and an Amazon Linux client resolves names through it, privately.

Everything is tagged `Project=gr-demo`. Resources that already exist in your account are never touched.

## Before you start

- An AWS account you use for labs, not production, and an AWS CLI profile for it with permissions to create these resources.
- Python 3.10+ and boto3 recent enough to know the Global Resolver API: `pip install -r requirements.txt`.
- `dig` 9.18 or newer for the DNS over HTTPS tests (`dig +https`). On macOS: `brew install bind`.
- Your public IP (for example from `curl ifconfig.me`) and, for the contractor test, the public IP of a second
  connection such as a phone hotspot.

Every command needs `--profile <your-profile> --account <your-12-digit-account-id>`. Before any change, the script
checks that the profile really is that account, and refuses otherwise.

## Run it

```bash
P="--profile my-lab --account 123456789012"

python3 lab.py plan $P                     # read-only: shows what will be built
python3 lab.py up-public $P --office-cidr 203.0.113.10/32 --contractor-cidr 198.51.100.20/32
python3 lab.py test-cmds $P                # prints the test commands for every case

# optional: the private side over Cloud WAN
python3 lab.py up-cwan $P                  # core network ~20-30 min, then the endpoint ~12 min
python3 lab.py up-branch $P                # branch VPC, VPN, router, client; ends with a test from the branch
python3 lab.py status $P                   # resolver, views, endpoint, Cloud WAN routes, VPN tunnels
```

If your IP changes, re-point the access sources with `python3 lab.py set-ips $P --office-cidr ... --contractor-cidr ...`.

**VPC Block Public Access:** if it is turned on in your account, `up-branch` stops after creating the branch VPC,
because the VPN router needs the internet. It prints the console steps and a CLI command to add an exclusion for
that one VPC. Add it yourself (the script never changes account safety settings), then run
`python3 lab.py up-branch $P --continue`.

## What you should see

| Test | Expected |
|---|---|
| Office IP asks for `app.corp.example.internal` | `10.20.1.10` (on both anycast IPs) |
| Office asks for `aws.amazon.com` | a public answer |
| Office asks for `blocked.example.net` | NXDOMAIN (the block rule) |
| Office asks for `portal.vendor.example.internal` | NXDOMAIN (that zone isn't in the office view) |
| Office asks for `www.example.com` | NXDOMAIN (the private zone `example.com` owns the whole name) |
| Contractor IP asks for `portal.vendor.example.internal` | `10.30.1.10`; `app.corp.example.internal` is NXDOMAIN |
| Any other IP with the access token | `10.20.1.10`; without the token the query is refused |
| Branch client over Cloud WAN, `dig @10.250.0.53 app.corp.example.internal` | `10.20.1.10`; blocked and vendor names NXDOMAIN |

## Delete the lab

```bash
python3 lab.py down $P
```

It deletes everything recorded in `state.json`, in the right order, then lists anything still tagged `Project=gr-demo`.
Deleting the Cloud WAN core network takes a while. If anything is still listed, wait 10 minutes and run
`python3 lab.py verify $P`: AWS can keep showing a deleted resource for a little while.
If you created a VPC Block Public Access exclusion, delete it in the VPC console.

## Notes

- `state.json` holds the access token and the VPN pre-shared keys. Don't commit or share it (it's in `.gitignore`).
- The Cloud WAN policy uses version `2026.10`, which private access to Global Resolver needs.
- The resolver's Regions and the Cloud WAN edges must overlap in at least two Regions for the private IP to answer.
- This is a lab, not a production setup: one AZ for the branch, test domains, and a 30-day token.
