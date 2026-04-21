# Suspicious IAM Privilege Change - Validation Note

## Detection
Title: Suspicious IAM Privilege Change
ATT&CK: T1098 - Account Manipulation / Cloud Privilege Escalation

## Lab Environment
AWS Free Tier account, IAM user VibsterrAdminIAM, region us-east-1

## Validation Method
Manual simulation using AWS CLI - created test IAM user and attached 
AdministratorAccess managed policy

## Commands Executed
aws iam create-user --user-name lab-detect-user
aws iam attach-user-policy --user-name lab-detect-user --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

## Raw Telemetry Confirmed
CloudTrail Event History captured the AttachUserPolicy event:
- Event time: April 20, 2026, 13:55:44 (UTC-04:00)
- Event source: iam.amazonaws.com
- Event name: AttachUserPolicy
- Source IP: 71.192.243.81 (lab host public IP)
- User agent: aws-cli
- Request parameters: userName=lab-detect-user, 
  policyArn=arn:aws:iam::aws:policy/AdministratorAccess

## Challenges Encountered
1. CloudTrail Event History took over 3 hours to display the event in 
   the AWS Console — CloudTrail is NOT real-time, events can be delayed
2. CLI command list-attached-user-policies confirmed the policy was attached 
   before CloudTrail showed the event — CLI verification is faster than 
   waiting for CloudTrail console
3. IAM events are global but CloudTrail Event History is region-specific 
   in the console — must ensure correct region (us-east-1) is selected

## Key Learning
- Cloud detection has NO Sysmon, NO Windows Event IDs — everything is API calls
- CloudTrail is the ONLY telemetry source for IAM changes
- One API call (AttachUserPolicy + AdministratorAccess) = full account 
  compromise with zero endpoint footprint
- ARN format: arn:aws:iam::aws:policy/AdministratorAccess — the "aws" 
  account ID means it's an AWS-managed policy, not custom
- CloudTrail delay means real-time detection requires CloudTrail integration 
  with a SIEM (like Wazuh with AWS module, Splunk, or Sentinel) — 
  the console Event History is for investigation, not alerting

## Tuning Change
None - first version matched correctly.

## Cleanup
aws iam detach-user-policy --user-name lab-detect-user --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-user --user-name lab-detect-user
Verified: aws iam get-user returns NoSuchEntity

## Screenshots
cloudtrail_attach_user_policy.png
cloudtrail_policy_attached_proof.png