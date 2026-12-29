# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Reads AWS Network Firewall alert logs from Amazon S3 and posts them to a Slack channel."""
import gzip
import json
import logging
import os
import urllib.parse
from ipaddress import ip_address, ip_network

import boto3
import urllib3

http = urllib3.PoolManager()
logger = logging.getLogger()
logger.setLevel(logging.INFO)
s3 = boto3.client('s3')
secrets = boto3.client('secretsmanager')

# Slack truncates long messages, so alerts are sent in batches below this size.
MAX_MESSAGE_CHARS = 30000


def lambda_handler(event, context):
    """Handles the S3 event. Every record in the event is processed."""
    slack_endpoint = get_secret()
    for record in event['Records']:
        bucket = record['s3']['bucket']['name']
        key = urllib.parse.unquote_plus(record['s3']['object']['key'], encoding='utf-8')
        logger.info("Processing s3://%s/%s", bucket, key)
        try:
            body = s3.get_object(Bucket=bucket, Key=key)['Body'].read()
            text = gzip.decompress(body).decode('utf-8')
            alerts = [alert for alert in parse_alerts(text) if is_publishable(alert)]
            post_slack_messages(slack_endpoint, alerts)
        except Exception:
            logger.exception("Error processing object %s from bucket %s", key, bucket)
            raise


def parse_alerts(raw_text):
    """Parses one JSON alert per line. Lines that are not valid JSON are skipped."""
    for line in raw_text.splitlines():
        if not line.strip():
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            logger.warning("Skipping a line that is not valid JSON")


def _in_network(cidr, address):
    try:
        return ip_address(address) in ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        return False


def is_publishable(alert):
    """Applies the optional source and destination CIDR filters (see the pattern for the rules)."""
    src_cidr = os.environ.get('srcCidr', '')
    dest_cidr = os.environ.get('destCidr', '')
    if not src_cidr and not dest_cidr:
        return True
    event = alert.get('event', {})
    include_src = True
    if src_cidr:
        matches = _in_network(src_cidr, event.get('src_ip'))
        include_src = matches if os.environ.get('srcCondition') == 'include' else not matches
    include_dest = True
    if dest_cidr:
        matches = _in_network(dest_cidr, event.get('dest_ip'))
        include_dest = matches if os.environ.get('destCondition') == 'include' else not matches
    return include_src or include_dest


def get_secret():
    """Returns the Slack webhook URL from AWS Secrets Manager."""
    response = secrets.get_secret_value(SecretId=os.environ['secretArn'])
    return json.loads(response['SecretString'])[os.environ.get('secretKey', 'webhookUrl')]


def batches(alerts):
    """Splits the alerts into JSON messages that stay below MAX_MESSAGE_CHARS."""
    batch, size = [], 2
    for alert in alerts:
        alert_size = len(json.dumps(alert)) + 2
        if batch and size + alert_size > MAX_MESSAGE_CHARS:
            yield json.dumps(batch)
            batch, size = [], 2
        batch.append(alert)
        size += alert_size
    if batch:
        yield json.dumps(batch)


def post_slack_messages(url, alerts):
    if not alerts:
        logger.info("No alert matches the filters. No message is published.")
        return
    for message in batches(alerts):
        msg = {
            "channel": os.environ['slackChannel'],
            "username": os.environ['slackUser'],
            "text": message,
            "icon_emoji": ""
        }
        resp = http.request('POST', url, body=json.dumps(msg).encode('utf-8'),
                            headers={'Content-Type': 'application/json'})
        logger.info("Slack response status: %s", resp.status)
        if resp.status >= 300:
            raise RuntimeError("Slack returned HTTP %s" % resp.status)
