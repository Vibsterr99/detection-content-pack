# Rule Authoring Standards

## Sigma as Source of Truth

All detections are authored in Sigma YAML format. KQL and SPL versions are generated using sigma-cli with the kusto and splunk backends. This ensures consistency — the same detection logic exists in one place and translations are automated, not independently maintained.

**Authoring workflow:**
1. Write the Sigma rule in detections/sigma/
2. Convert to KQL: `sigma convert -t kusto rule.yml > detections/kql/rule.kql`
3. Convert to SPL: `sigma convert -t splunk -p splunk_windows rule.yml > detections/spl/rule.spl`
4. Review the converted output for correctness — sigma-cli translations may need manual review for complex logic

**When sigma-cli cannot convert:** Some Sigma features (like correlation syntax for brute-force detection) are not supported by all backends. In these cases, write the base Sigma rule with simple matching logic and create manual platform-specific correlation queries documented alongside the converted files.

## Naming Conventions

| File Type | Convention | Example |
|-----------|-----------|---------|
| Sigma rules | lowercase_underscore.yml | encoded_powershell_execution.yml |
| KQL conversions | same name as Sigma but .kql | encoded_powershell_execution.kql |
| SPL conversions | same name as Sigma but .spl | encoded_powershell_execution.spl |
| Validation notes | detection_name_validation.md | encoded_powershell_execution_validation.md |
| Screenshots | detection_name_description.png | encoded_powershell_execution_raw_event.png |

## Sigma Rule Structure

Every rule follows this structure:

```yaml
title: Clear, descriptive name of what the detection catches
id: UUID format (a1b2c3d4-xxxx-xxxx-xxxx-xxxxxxxxxxxx)
status: test
description: One sentence explaining the detection behavior and why it matters
author: Vaibhav Srivastava
date: YYYY/MM/DD
logsource:
    category: process_creation  # or omit for non-process detections
    product: windows            # or aws
    service: security           # if targeting specific Windows log
detection:
    selection_name:
        FieldName|modifier: 'value'
    condition: selection logic
falsepositives:
    - Specific, named examples of legitimate triggers
level: low/medium/high/critical
tags:
    - attack.tactic_name
    - attack.technique_id
```

## Detection Build Loop

This is the process followed for every detection. Never skip steps.

1. **Behavior first** — describe what the attacker is doing in plain English
2. **Telemetry check** — verify the raw event exists in Wazuh before writing any rule
3. **Field inspection** — expand the JSON tab and record exact field names and values
4. **Rule logic** — write the Sigma rule matching those exact fields
5. **Convert** — generate KQL and SPL using sigma-cli
6. **Validate** — re-run the simulation and confirm the rule logic would match
7. **Tune** — identify one false positive scenario and add an exclusion or note
8. **Document** — save the raw event screenshot, validation note, and tuning decision

## The Golden Rule

Never write the detection first. Always verify the raw event and its exact field names first. A rule that looks correct but doesn't match real telemetry field names will never fire in production.

## Sigma Modifiers Reference

| Modifier | Meaning | When to Use |
|----------|---------|-------------|
| contains | Substring match (OR across list) | When matching keywords in command lines |
| contains\|all | All items must be present (AND) | When multiple flags must appear together (schtasks, sc.exe) |
| endswith | String ends with value | When matching executable names in image paths |
| startswith | String starts with value | When matching known path prefixes |

## Level Guidelines

| Level | When to Use | Example |
|-------|-------------|---------|
| critical | Immediate investigation required, high confidence of malicious activity | LSASS access, admin policy attachment in cloud |
| high | Strong signal, should be investigated same day | Encoded PowerShell, suspicious parent-child chain, admin group change |
| medium | Moderate signal, may need correlation with other events | Download cradle (common in admin work), scheduled task creation |
| low | Informational, useful for hunting but too noisy for alerting | Individual failed logon (without correlation) |

## Honesty Rule

Only claim what was actually built and validated. The KQL and SPL files in this repo are sigma-cli translations — not queries that were run against live Splunk or Sentinel instances. The validation platform is Wazuh. This is documented honestly in the README and telemetry-sources.md.
