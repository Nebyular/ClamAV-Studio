# Security Policy

## Supported Versions

Security fixes are developed against the latest release and the current default
branch. Older builds may not receive separate patches.

## Reporting A Vulnerability

Please use a private GitHub Security Advisory:

https://github.com/nebyular/ClamAV-Studio/security/advisories/new

Do not open a public issue for a vulnerability before it has been reviewed.
Include the affected version, macOS version, reproduction steps, and impact.
Do not upload live malware, private scan transcripts, or personal file paths.
The EICAR test file is preferred when it can demonstrate the problem safely.

## Scope

Useful reports include scan-result misclassification, quarantine escape or
integrity failures, unsafe command construction, update verification bypasses,
background-agent persistence problems, and unintended disclosure of local data.

ClamAV engine detections and signature coverage should be reported to the
ClamAV project unless ClamAV Studio presents or handles the result incorrectly.
