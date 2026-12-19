# Security policy

client-cli-rs is a command line client that holds credentials (tokens, client secrets, keystore passwords) and talks to servers it does not control, so a vulnerability in it matters.
Please report one privately, and give us the chance to fix it before it is public.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting: on the repository's **Security** tab, choose
**Report a vulnerability**, or go straight to
[the form](https://github.com/oxidestack/client-cli-rs/security/advisories/new). Only the maintainers see the report.

**Do not open a public issue, discussion or pull request for a vulnerability.**

What helps us most:

- the version: the release, or the commit you built;
- the command line and the configuration file (`kcadm.config`) involved, with secrets removed;
- what the server or the file system presented, and what happens;
- what it lets an attacker do: leak a token or secret, write a file, run a command, reach another host.

## What happens next

We answer in the report's thread, confirm the problem or explain why it is not one, and agree with you on a fix and a
date to disclose it. The fix is released with a GitHub security advisory, a CVE where one applies, and an entry in
the release notes; you are credited in the advisory unless you would rather not be.

## Supported versions

Security fixes go into the latest release. Upgrade to it to get them; earlier releases are not patched.

## What is in scope

- The tools: their command line, the way they store and read credentials, and how they handle a server's answer.

A vulnerability in Keycloak itself belongs to the [Keycloak project](https://github.com/keycloak/keycloak/security).
If a client-cli-rs behaviour makes it reachable, report it here too.
