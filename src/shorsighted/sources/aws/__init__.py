"""AWS inventory. Constants live here so config validation needn't import boto3."""

import re

ALL_SERVICES = ("route53", "elb", "cloudfront", "apigw", "acm", "ec2")
# us-east-1, us-gov-west-1, cn-north-1, ap-southeast-5, eusc-de-east-1, ...
REGION_RE = re.compile(r"^[a-z]{2,4}(-[a-z]+)+-\d+$")
ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/.+$")
