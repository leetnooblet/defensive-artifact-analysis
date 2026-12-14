# Detection drafts

Status: DRAFT ONLY. NOT DEPLOYED. No live system was changed.

## Detection idea

- Behavior:
- Evidence:
- Required telemetry:
- Confidence:
- Expected false positives:
- Tuning and exclusions:
- Safe validation data:
- Rollback or disable plan:

## YARA draft

```yara
rule DRAFT_replace_me {
    meta:
        status = "draft_not_deployed"
        description = "Replace with evidence-backed behavior or artifact traits"
    strings:
        $a = "REPLACE_WITH_REVIEWED_STRING" ascii wide
    condition:
        uint16(0) == 0x5A4D and $a
}
```

Validation: test against harmless synthetic files and a known-clean corpus. Record misses and false positives.

## Sigma draft

```yaml
title: DRAFT Replace Me
status: experimental
description: Draft only, not deployed
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\explorer.exe'
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  condition: selection
falsepositives:
  - Legitimate administration launched from the Run dialog
level: medium
```

Validation: replay sanitized historical telemetry or synthetic events. Confirm field names for the actual collector before any deployment decision.

## Wazuh draft

```xml
<!-- DRAFT ONLY. NOT DEPLOYED. IDs and fields require local review. -->
<group name="draft_defensive_artifact,">
  <rule id="100000" level="7">
    <description>Draft behavior requiring analyst review</description>
  </rule>
</group>
```

Validation: confirm decoder fields, rule ID availability, rule test output, alert volume, and rollback in a non-production test. Deployment is a separate explicit decision.
