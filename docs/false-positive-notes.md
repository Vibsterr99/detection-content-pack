# False Positive Notes

This document records known false positive sources for each detection and how to handle them in production environments. In the lab, false positives were minimal because the environment is controlled. In production, these become the primary tuning challenge.

## Detection #1 - Encoded PowerShell Execution

**Expected false positives:**
- SCCM/Intune deployment scripts that use -EncodedCommand to pass complex multi-line commands
- Some vendor installers wrap their setup logic in encoded PowerShell for portability
- DSC (Desired State Configuration) modules occasionally use encoded commands

**How to tune:**
- Allowlist specific parent processes associated with known management tools
- Allowlist specific user accounts used by automation platforms
- Consider requiring a minimum Base64 string length to reduce noise from short encoded commands

## Detection #2 - PowerShell Download Cradle

**Expected false positives:**
- Package managers (NuGet, Chocolatey) use Invoke-WebRequest for downloads
- Windows Update components occasionally trigger PowerShell web requests
- IT automation scripts pulling configs from internal repositories
- Software updaters that use PowerShell for update checks

**How to tune:**
- Allowlist internal domains and artifact repositories
- Allowlist known automation service accounts
- Consider combining with destination reputation data in production

## Detection #3 - Suspicious Parent-Child Process Chain

**Expected false positives:**
- Login scripts that use wscript.exe or cscript.exe to configure environments
- Software packaging tools (WISE, InstallShield) that chain script hosts to PowerShell
- Some enterprise backup solutions use unusual process chains

**How to tune:**
- Profile legitimate admin tooling by host role (admin jump boxes vs user workstations)
- Allowlist specific script paths that are part of approved workflows
- Use signer information to separate trusted from unsigned parent processes

## Detection #4 - Scheduled Task Creation

**Expected false positives:**
- Software deployment tools (SCCM, PDQ Deploy) creating tasks during installation
- Windows Update creating maintenance tasks
- Antivirus products scheduling scan tasks
- IT maintenance scripts creating legitimate cleanup tasks

**How to tune:**
- Exclude known task names from approved software
- Focus alerting on tasks where the /TR path points to user-writable directories (AppData, Temp, Public)
- Separate alerting thresholds for servers vs workstations

## Detection #5 - Malicious Service Creation

**Expected false positives:**
- IT agent deployments (monitoring agents, endpoint protection) creating services
- Software installations that register Windows services
- Driver installations creating kernel-mode services

**How to tune:**
- Focus on services where binPath contains cmd.exe, powershell.exe, or points to user-writable paths
- Allowlist services from signed, known vendors after confirming their naming patterns
- Alert on services created by non-admin accounts or from unusual parent processes

## Detection #6 - LSASS Access/Dump

**Expected false positives:**
- EDR/antivirus products that scan process memory as part of their protection
- Windows Defender itself accessing LSASS for credential guard operations
- Backup software that captures system state including process memory

**How to tune:**
- Exclude known EDR/AV processes by their signed image path
- Filter on GrantedAccess values — 0x1000 (PROCESS_QUERY_LIMITED_INFORMATION) is low risk, 0x1FFFFF (PROCESS_ALL_ACCESS) is critical
- Use the CallTrace field to identify legitimate vs suspicious access patterns

## Detection #7 - Local Admin Creation

**Expected false positives:**
- IT provisioning processes creating service accounts during server builds
- Break-glass account creation during incident response
- Image build processes in staging environments

**How to tune:**
- Suppress during approved change windows for server provisioning
- Correlate account creation with subsequent privilege assignment — creation alone may be lower priority than creation followed by immediate admin group addition
- Differentiate between server (expected) and workstation (unexpected) account creation

## Detection #8 - Firewall Disable

**Expected false positives:**
- IT administrators troubleshooting network connectivity
- Some software installers temporarily disable the firewall during setup
- Group Policy changes that modify firewall state

**How to tune:**
- Correlate with change management tickets if available
- Alert differently on workstations vs servers
- Focus on netsh commands that disable ALL profiles vs single profile changes

## Detection #9 - Brute-Force Sequence

**Expected false positives:**
- Vulnerability scanners and penetration testing tools
- Password audit tools running authorized assessments
- Service accounts with expired passwords failing repeatedly
- VPN gateways and federation services generating authentication noise

**How to tune:**
- Set separate thresholds for internal vs external source IPs
- Exclude known scanner and audit tool source IPs
- Use the success-after-failure pattern (fail-fail-fail-success) as a higher priority alert
- Adjust the time window and count threshold based on environment baseline

## Detection #10 - Cloud IAM Privilege Change

**Expected false positives:**
- Terraform and CloudFormation deployments that modify IAM policies
- Approved IAM automation roles used by platform engineering
- CI/CD pipelines that create temporary deployment credentials

**How to tune:**
- Maintain a watchlist of approved IAM automation roles
- Use change windows to separate expected infrastructure work from suspicious access expansion
- Focus on AttachUserPolicy with AdministratorAccess specifically, rather than all IAM changes
- Alert on actions from rare or first-seen principals
