# Security policy

fs-sandbox-mcp exists to keep an AI agent inside the folders you allow, so we treat any way out of those folders as a security bug.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.3 and later | yes |
| 0.2.2 and earlier | no: affected by the dangling-symlink escape fixed in 0.2.3 |

## Reporting a vulnerability

Please report privately, not in a public issue:

- **GitHub:** [report a vulnerability](https://github.com/cardinelabs/fs-sandbox-mcp/security/advisories/new) (Security tab → "Report a vulnerability").
- **Email:** daledomail@gmail.com (put "Security" in the subject).

Include the version, your operating system, the policy or environment variables you used, and the steps or a small script that shows the problem.

What to expect:

- an acknowledgement within 3 working days;
- a first assessment within 7 days;
- a fix and a new release as soon as it is ready, normally within 30 days for confirmed issues, and a GitHub security advisory;
- credit in the changelog and the advisory, under the name you prefer, unless you ask to stay anonymous.

Please give us a reasonable time to release a fix before disclosing details publicly. We will not take action against good-faith research that respects this policy and avoids other people's data.

## Scope

In scope: anything that lets a client read, list, create or change files outside the configured roots, read files matching the deny patterns, write to a read-only root, bypass the size limit, or alter the audit log without detection.

Out of scope: other tools the client may have (for example a shell tool), and files the user deliberately places inside the allowed folders.
