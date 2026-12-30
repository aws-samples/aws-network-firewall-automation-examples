# Send alerts from AWS Network Firewall to a Slack channel

> **Disclaimer:** This is sample code for non-production usage. Work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment. See [SECURITY.md](SECURITY.md) for the services used, the permissions and the accepted trade-offs.

This sample deploys AWS Network Firewall in a distributed deployment model and sends the alerts that the firewall generates to a configurable Slack channel in near real time.

AWS Network Firewall delivers alert logs only to Amazon S3, Amazon CloudWatch Logs or Amazon Data Firehose. Acting on an alert there needs offline analysis. This solution adds a Lambda function that reads each alert object, applies an optional source and destination CIDR filter, and posts the alerts to Slack. You can use it as a template for other targets such as PagerDuty, Jira or email.

## Architecture

![Architecture diagram](docs/architecture.jpg)

1. The VPC has two firewall subnets (with Network Firewall endpoints) and two protected subnets. Traffic in and out of the protected subnets passes through the firewall.
2. Network Firewall writes all alert logs to an Amazon S3 bucket (`nfwAlerts/` prefix).
3. S3 invokes a Lambda function when an object that ends in `.gz` is created.
4. The Lambda function reads the Slack webhook URL from AWS Secrets Manager, filters the alerts, and posts them to Slack.

Resources that the templates create:

- VPC, four subnets, an internet gateway and four route tables
- Network Firewall with a firewall policy and an alert logging configuration
- Amazon S3 alert bucket (encrypted, versioned, public access blocked, TLS only) and a second bucket for its access logs
- AWS KMS key that encrypts the Slack secret, the Lambda environment variables and the Lambda log group
- AWS Secrets Manager secret that holds the Slack webhook URL
- Lambda function, its IAM role and policy (limited to the one secret, the alert objects and its own log group), and its log group

Not included: the Slack channel and webhook, a test EC2 instance, test firewall rules and the traffic that triggers them, and the S3 bucket that holds the source files.

## Prerequisites

- An AWS account and permissions to create the resources above (including IAM roles and KMS keys).
- A Slack channel and an [incoming webhook URL](https://api.slack.com/messaging/webhooks). The template accepts only `https://hooks.slack.com/` URLs, so that alerts can't go to a mistyped endpoint. Webhooks that you create through a Slack app post to the channel that you chose when you created them, and Slack ignores the `channel` and `username` values that the function sends. Those values are used only with legacy webhooks.
- An Amazon S3 bucket in the Region where you deploy, to hold the template and code files.

## Deploy

1. Create or choose the S3 bucket (with a prefix, for example `nfw-slack`). Block public access on it.
2. Copy these files from the `src` folder to the bucket and prefix:
   `base.yml`, `igw-ingress-route.yml`, `slack-lambda.py`, `slackLambda.yml`, `decentralized-deployment.yml`, `protected-subnet-route.yml`, `slack-lambda.py.zip`
3. In the AWS CloudFormation console, create a stack from `base.yml` in the same Region as the bucket. Enter the parameters in the next table. Select the check box to acknowledge that CloudFormation might create IAM resources (with custom names).

### Parameters

| Parameter | Description | Sample value |
|---|---|---|
| `pVpcName` | Name of the VPC. | `Inspection` |
| `pVpcCidr` | CIDR range of the VPC. | `10.10.0.0/16` |
| `pVpcInstanceTenancy` | `default` or `dedicated`. | `default` |
| `pAvailabilityZone1`, `pAvailabilityZone2` | Two Availability Zones in the Region. | `us-east-1a`, `us-east-1b` |
| `pNetworkFirewallSubnet1Cidr`, `pNetworkFirewallSubnet2Cidr` | Firewall subnet CIDRs (minimum /28). | `10.10.1.0/24`, `10.10.2.0/24` |
| `pProtectedSubnet1Cidr`, `pProtectedSubnet2Cidr` | Workload subnet CIDRs. | `10.10.3.0/24`, `10.10.4.0/24` |
| `pS3BucketName` | Existing bucket that holds the files from step 2. | `amzn-s3-demo-source-bucket` |
| `pS3KeyPrefix` | Prefix of the files in that bucket. | `nfw-slack` |
| `pAWSSecretName4Slack` | Name of the secret that holds the Slack URL. | `SlackEnpoint-Cfn` |
| `pSecretKey` | Key in the secret. Use the default. | `webhookUrl` |
| `pWebHookUrl` | The Slack webhook URL (hidden in the console). | your URL |
| `pSlackChannelName`, `pSlackUserName` | Slack channel and user name (legacy webhooks only). | `nfw-notifications`, `Slack User` |
| `pSecretTagName`, `pSecretTagValue` | Tag on the secret. | `AppName`, `LambdaSlackIntegration` |
| `pAlertS3Bucket` | Name of the alert bucket to create (at most 58 characters). The stack also creates `<name>-logs`. | `amzn-s3-demo-nfw-alerts` |
| `pdestCidr`, `pdestCondition` | Destination CIDR filter (empty for none) and `include` or `exclude`. | `10.10.0.0/16`, `include` |
| `psrcCidr`, `psrcCondition` | Source CIDR filter (empty for none) and `include` or `exclude`. | `203.0.113.0/24`, `include` |

If the stack fails to create, check that the two Availability Zone values belong to the Region that you deploy in.

### Filter behavior

If you leave both filters empty, all alerts go to Slack. Otherwise the source and destination IP of each alert are checked against the configured CIDR ranges. A filter that you leave empty counts as a match, so an alert is sent when the source or the destination passes its filter. Because of this, a filter has an effect only when you configure both the source and the destination range. With `include`, an IP passes when it is inside the range. With `exclude`, it passes when it is outside the range. The solution supports one CIDR range for the source and one for the destination.

| | Configured CIDR | Alert IP | Condition | Alert |
|---|---|---|---|---|
| Source | 10.0.0.0/16 | 10.0.0.25 | include | Yes |
| Destination | 100.0.0.0/16 | 202.0.0.13 | include | |
| Source | 10.0.0.0/16 | 10.0.0.25 | exclude | No |
| Destination | 100.0.0.0/16 | 202.0.0.13 | include | |
| Source | 10.0.0.0/16 | 90.0.0.25 | include | No |
| Destination | 100.0.0.0/16 | 202.0.0.13 | include | |

## Test

The templates don't create a test instance. To generate an alert:

1. Launch an Amazon Linux 2023 instance in a protected subnet. The subnet assigns a public IP address. Use a security group that allows HTTP (port 80) **only from your own IP address** (the **My IP** option). Don't allow `0.0.0.0/0`.
2. Use this user data to start a web server:
   ```
   #!/bin/bash
   dnf install -y httpd
   systemctl enable --now httpd
   echo "Hello!! this is a NFW alert test page, 200 OK" > /var/www/html/index.html
   ```
3. In the Network Firewall console, create a stateful rule group with an alert rule (for example, protocol `HTTP`, any source and destination, action `Alert`). Add it to the firewall policy `AWS-Network-Firewall-Policy`.
4. The policy that the template creates passes all traffic with the stateless action `Pass`, so the packets never reach the stateful rules. In the policy, change the stateless default actions (both the default action and the default action for fragmented packets) to **Forward to stateful rule groups**. You can also add a stateless rule that forwards the test traffic.
5. Open `http://<public IP of the instance>` from your computer. The firewall logs an alert and the alert appears in Slack. The message can take up to five minutes, because Network Firewall writes the log objects to S3 in batches.

If your account uses VPC Block Public Access in `block-ingress` mode, requests from the internet to the instance are blocked and no alert is generated. Don't turn it off for this test. Instead, send traffic out from the instance: allow outbound HTTP only to one destination IP address in the security group, and run `curl http://<that IP>/` on the instance. The alert rule then matches the outbound request. Use an alert rule on `tcp` port 80 (for example `alert tcp any any -> any 80`) if the destination doesn't answer HTTP.

If you want to test the filter, use a CIDR range that isn't too narrow (a /32 would be too narrow and a /8 too broad).

## Data that leaves AWS

The function sends the alert details to Slack: source and destination IP addresses and ports, the protocol, the rule signature and the action (and domain names, if your rules match them). Slack is outside AWS, so check that this data can be shared with your Slack workspace before you deploy, and use the CIDR filters to limit what is sent.

## Production hardening

This is a sample. For production, consider these items that the sample leaves out on purpose:

- Run the Lambda function in a VPC (it needs a NAT gateway or VPC endpoints to reach Secrets Manager and Slack), add a dead-letter queue, and set reserved concurrency.
- The access-log bucket (`<name>-logs`) has no access logging of its own, because logging a bucket to itself creates a log for every log write. Add a separate bucket if you need it.
- Turn on S3 Object Lock if your compliance rules need immutable alert logs.
- The Slack webhook URL can't be rotated automatically by Secrets Manager. Rotate it in Slack and update the secret on a schedule.
- The protected subnets assign public IP addresses and route to an internet gateway so that you can send test traffic through the firewall. Use private subnets for real workloads.
- The IAM role and resource names are fixed (`SlackIntegration` and `<Region>-SlackIntegrationLambdaExecutionRole`), so deploy one copy per account and Region.

## Clean up

1. Delete the instance and the firewall rule group that you added for the test (remove it from the firewall policy first).
2. Empty the alert bucket (`pAlertS3Bucket`), including all object versions.
3. Delete the `base.yml` stack. The `<pAlertS3Bucket>-logs` bucket is kept (retained by the template). Empty it, including all object versions, and delete it.
4. Delete the S3 bucket that holds the template files. The KMS key goes into a pending deletion period (30 days by default).

Network Firewall endpoints are billed per hour, so delete the stack when you finish testing.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](../LICENSE) file.
