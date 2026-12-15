# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories:
open https://github.com/satyakwok/tamperlog/security/advisories/new.
Do not open a public issue for a vulnerability.

Include the version or commit, what an attacker can do, and the steps or code
to reproduce it. You get a reply within 7 days.

## In scope

- A change to stored rows, an export or an anchors file that verification
  reports as `Ok`, outside the cases listed under "What it does not detect"
  in the README.
- Key material in logs, error messages, `Debug` output or files.
- Inputs that make the library, the CLI or the server panic, hang or use
  unbounded memory.
- Authentication bypass in `tamperlog-server`.

## Supported versions

Only the latest release gets fixes.
