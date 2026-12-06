"""Seed a moto account with one of everything ShorSighted inventories."""

from __future__ import annotations

from typing import Any

import boto3

from tests.fixtures.certs import make_cert

REGION: Any = "us-east-1"  # boto3 stubs type regions as a Literal


def _pem(issued: Any) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import serialization

    cert = issued.cert.public_bytes(serialization.Encoding.PEM)
    key = issued.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert, key


def seed(session: boto3.session.Session) -> dict[str, Any]:
    out: dict[str, Any] = {}
    ec2 = session.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{z}")[
            "Subnet"
        ]["SubnetId"]
        for i, z in ((1, "a"), (2, "b"))
    ]

    # ACM: one imported P-256 cert (in use by the ALB below).
    root = make_cert("Seed Root", "p256", ca=True, days=3650)
    leaf = make_cert("shop.example.com", "p256b", root, days=90)
    cert_pem, key_pem = _pem(leaf)
    chain_pem, _ = _pem(root)
    acm = session.client("acm", region_name=REGION)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, CertificateChain=chain_pem
    )["CertificateArn"]
    out["cert_arn"] = cert_arn

    # ELBv2: internet-facing ALB with HTTPS on a classical policy, plus an internal NLB.
    elbv2 = session.client("elbv2", region_name=REGION)
    alb = elbv2.create_load_balancer(Name="shop-alb", Subnets=subnets, Scheme="internet-facing")[
        "LoadBalancers"
    ][0]
    tg = elbv2.create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][
        0
    ]["TargetGroupArn"]
    elbv2.create_listener(
        LoadBalancerArn=alb["LoadBalancerArn"],
        Protocol="HTTPS",
        Port=443,
        SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06",
        Certificates=[{"CertificateArn": cert_arn}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )
    elbv2.create_listener(
        LoadBalancerArn=alb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )
    internal = elbv2.create_load_balancer(
        Name="internal-nlb", Subnets=subnets, Scheme="internal", Type="network"
    )["LoadBalancers"][0]
    elbv2.create_listener(
        LoadBalancerArn=internal["LoadBalancerArn"],
        Protocol="TLS",
        Port=8443,
        SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06",
        Certificates=[{"CertificateArn": cert_arn}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )
    out["alb"] = alb

    # Classic ELB with an HTTPS listener.
    elb = session.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="legacy",
        Listeners=[
            {
                "Protocol": "HTTPS",
                "LoadBalancerPort": 443,
                "InstanceProtocol": "HTTP",
                "InstancePort": 80,
                "SSLCertificateId": cert_arn,
            }
        ],
        AvailabilityZones=[f"{REGION}a"],
    )

    # Route53: public zone with an alias to the ALB, a CNAME, a wildcard, a TXT; plus a private zone.
    r53 = session.client("route53")
    zone = r53.create_hosted_zone(Name="example.com", CallerReference="1")["HostedZone"]["Id"]
    changes = [
        {
            "Name": "shop.example.com.",
            "Type": "A",
            "AliasTarget": {
                "HostedZoneId": alb["CanonicalHostedZoneId"],
                "DNSName": f"dualstack.{alb['DNSName']}.",
                "EvaluateTargetHealth": False,
            },
        },
        {
            "Name": "www.example.com.",
            "Type": "CNAME",
            "TTL": 60,
            "ResourceRecords": [{"Value": "d111.cloudfront.net"}],
        },
        {
            "Name": "\\052.example.com.",
            "Type": "A",
            "TTL": 60,
            "ResourceRecords": [{"Value": "192.0.2.1"}],
        },
        {
            "Name": "example.com.",
            "Type": "TXT",
            "TTL": 60,
            "ResourceRecords": [{"Value": '"v=spf1"'}],
        },
        {
            "Name": "example.com.",
            "Type": "MX",
            "TTL": 60,
            "ResourceRecords": [{"Value": "10 mx1.example.com."}, {"Value": "20 mx2.example.net."}],
        },
        {
            "Name": "nomail.example.com.",
            "Type": "MX",
            "TTL": 60,
            "ResourceRecords": [{"Value": "0 ."}],
        },
    ]
    batch: Any = {"Changes": [{"Action": "CREATE", "ResourceRecordSet": c} for c in changes]}
    r53.change_resource_record_sets(HostedZoneId=zone, ChangeBatch=batch)
    pz = r53.create_hosted_zone(
        Name="corp.internal",
        CallerReference="2",
        VPC={"VPCRegion": REGION, "VPCId": vpc},
        HostedZoneConfig={"PrivateZone": True, "Comment": ""},
    )["HostedZone"]["Id"]
    r53.change_resource_record_sets(
        HostedZoneId=pz,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "db.corp.internal.",
                        "Type": "A",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": "10.0.1.5"}],
                    },
                }
            ]
        },
    )

    # CloudFront distribution with an alias and a legacy minimum protocol.
    cf = session.client("cloudfront")
    cf.create_distribution(
        DistributionConfig={
            "CallerReference": "cf1",
            "Aliases": {"Quantity": 1, "Items": ["cdn.example.com"]},
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "o",
                        "DomainName": "origin.example.com",
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                        },
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "o",
                "ViewerProtocolPolicy": "redirect-to-https",
                "MinTTL": 0,
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
            "ViewerCertificate": {
                "ACMCertificateArn": cert_arn,
                "SSLSupportMethod": "sni-only",
                "MinimumProtocolVersion": "TLSv1",
            },
            "Comment": "",
            "Enabled": True,
        }
    )

    # API Gateway custom domains (REST v1 + HTTP v2).
    apigw = session.client("apigateway", region_name=REGION)
    apigw.create_domain_name(
        domainName="api.example.com",
        regionalCertificateArn=cert_arn,
        endpointConfiguration={"types": ["REGIONAL"]},
        securityPolicy="TLS_1_0",
    )
    apigw2 = session.client("apigatewayv2", region_name=REGION)
    apigw2.create_domain_name(
        DomainName="ws.example.com",
        DomainNameConfigurations=[
            {"CertificateArn": cert_arn, "EndpointType": "REGIONAL", "SecurityPolicy": "TLS_1_2"}
        ],
    )

    # EC2: one instance behind an SG with 22 open to the world, one with 22 restricted.
    sg_open = ec2.create_security_group(GroupName="ssh-open", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_open,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    sg_closed = ec2.create_security_group(GroupName="ssh-vpn", Description="x", VpcId=vpc)[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=sg_closed,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.8.0.0/16"}],
            }
        ],
    )
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    for sg, name in ((sg_open, "bastion"), (sg_closed, "app")):
        ec2.run_instances(
            ImageId=ami,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[
                {
                    "DeviceIndex": 0,
                    "SubnetId": subnets[0],
                    "Groups": [sg],
                    "AssociatePublicIpAddress": True,
                }
            ],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}
            ],
        )
    return out
