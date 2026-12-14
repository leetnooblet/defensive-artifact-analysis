# ClickFix and CrocoRat defensive example

This example is based on public Flare and Dark Reading reporting from October 2026. It contains no malicious command, live indicator, sample, or reproduction step.

## Provenance and limits

John Hammond posted a reel on December 11, 2026. Flare had captured CrocoRat packages from late August through late September 2026 and published research in October 2026, with Dark Reading covering it on October 6, 2026. Researchers did not know how victims were first directed to the lure. Attribution evidence was very limited.

A launcher script that distinguished domain-joined from standalone systems was not observed executing. Treat that branch as designed behavior, not confirmed runtime behavior.

## Behavior chain

1. A fake verification page spoofs familiar CAPTCHA branding.
2. Page script places a command on the clipboard and instructs the person to open the Windows Run dialog and paste it.
3. The visible command resembles a DNS lookup for a familiar domain, but specifies an attacker-controlled resolver.
4. A DNS TXT answer supplies the next stage, keeping that stage out of the clipboard text.
5. The chain downloads an archive containing a portable Python runtime and encrypted components into a writable application directory.
6. Python components run without depending on a system Python installation, and a scheduled task provides logon persistence.
7. Reported goals include remote access and theft of credentials, browser data, cryptocurrency wallets, and recovery phrases.

## Defensive detections to draft

- Browser activity followed closely by Explorer launching PowerShell or another script interpreter.
- PowerShell DNS TXT lookups that specify an unusual external resolver, especially when followed by web retrieval or archive creation.
- Script interpreters or unsigned runtimes executing from ProgramData, AppData, Temp, Downloads, or a recently extracted archive.
- Scheduled tasks created by a script interpreter or recently dropped binary, especially tasks that launch code from writable paths.
- Suspicious access to browser profile, cookie, login, extension, or wallet storage by a newly dropped runtime.
- Correlation across the chain rather than an alert on one filename, hash, or address.

## False positives

Legitimate administrators use the Run dialog and PowerShell. Developers use portable Python, DNS TXT lookups, and scheduled tasks. Software updaters write to ProgramData. Detection quality comes from lineage, timing, writable-path execution, persistence, and browser access appearing together.

## User rule

A real CAPTCHA never asks a person to open Windows Run, PowerShell, or Terminal and paste a command. Close the page and call IT.

## Response boundary

If infection is confirmed, assume credential and wallet exposure may have occurred, preserve evidence, isolate through the organization's approved process, and rotate exposed credentials from a clean device. This example does not authorize sample execution, infrastructure contact, or live detection deployment.
