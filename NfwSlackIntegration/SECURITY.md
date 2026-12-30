# Security notes for NfwSlackIntegration

This is sample code for non-production use. Review it with your security team before you deploy it.

## Services and permissions

- **AWS Network Firewall**: sends ALERT logs to the alert bucket.
- **Amazon S3**: the alert bucket and its access-log bucket. Both are encrypted (SSE-S3), versioned, block public access, and deny requests that don't use TLS. The bucket policy allows only `delivery.logs.amazonaws.com` from your account to write under `nfwAlerts/`.
- **AWS KMS**: a customer managed key (rotation on) encrypts the Slack secret, the Lambda environment variables and the Lambda log group.
- **AWS Secrets Manager**: stores the Slack webhook URL. The `pWebHookUrl` parameter uses `NoEcho`.
- **AWS Lambda**: the execution role can only write to its own log group, read one secret, decrypt with the one key (through Secrets Manager and Lambda only) and read objects under `nfwAlerts/` in the alert bucket.

## Data that leaves AWS

Alert data (source and destination IP addresses and ports, protocol, rule signature, action, and domain names if your rules match them) is sent to Slack, which is outside AWS. Make sure that you may share this data with your Slack workspace. The `pWebHookUrl` parameter accepts only `https://hooks.slack.com/` URLs.

## Accepted for a sample

- Lambda is not in a VPC, has no dead-letter queue and no reserved concurrency.
- S3 Object Lock is not enabled.
- The access-log bucket has no access logging of its own (logging it to itself would create a log for every log write). Use a separate bucket if you need it.
- The Slack webhook secret has no rotation schedule (Slack webhooks can't be rotated automatically).
- Protected subnets assign public IP addresses and the firewall subnets route to an internet gateway, so that test traffic can pass through the firewall.
- Server-side encryption of the S3 buckets uses SSE-S3, because S3 can't deliver server access logs to a bucket that uses SSE-KMS.

## Reporting a security issue

See [CONTRIBUTING](../CONTRIBUTING.md#security-issue-notifications).
