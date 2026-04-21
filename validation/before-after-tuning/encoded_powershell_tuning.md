# Encoded PowerShell Execution - Tuning Note

## Before

Rule matched these CommandLine indicators:
- -EncodedCommand
- -encodedcommand
- -enc

## After

Added:
- -E (single capital E with spaces)

## Reason

Atomic Red Team T1059.001 Test #15 (ATHPowerShellCommandLineParameter -EncodedCommand parameter variations) used the shortest possible PowerShell flag abbreviation: `-E`. PowerShell accepts abbreviated parameter names, so `-E`, `-En`, `-Enc`, `-Enco`, etc. all resolve to `-EncodedCommand`.

The original rule missed this because it only matched the longer forms. Real-world attackers specifically use the shortest abbreviation to evade detection rules that only match the full flag name.

## Impact

Without this tuning change, an attacker using `powershell.exe -E <base64>` would bypass the detection entirely while achieving the same result as `powershell.exe -EncodedCommand <base64>`.
