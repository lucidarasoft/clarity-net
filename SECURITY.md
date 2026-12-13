<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Security policy

## Report a vulnerability

Please do not open a public issue for a security problem.

1. Open [Report a vulnerability](https://github.com/lucidarasoft/clarity-net/security/advisories/new)
   (the repository's **Security** tab, then **Report a vulnerability**).
2. Say what you found, the version (`claritynet --version` or Settings > About and updates), and the steps to see it.
3. We aim to answer within 7 days. We fix it, tell you before the fix is public, and name you in the
   release notes if you want.

Only the maintainers can read your report.

## Supported versions

Only the newest release is supported. ClarityNet updates itself (for Docker and some installs, it shows the command to
update). Please update first and check that the problem is still there.

## In scope

- A way past the sign-in, the setup code or the waits after wrong passwords.
- A way for another website, or a device on your network, to read or change the dashboard's data.
- A device name, or other text from the network, that runs as code in the page.
- A password, session, token or secret address that shows in a log, a saved report or a backup.
- An update that installs without a valid LucidaraSoft signature.
- A Docker image that is not signed by this repository's release job.

Out of scope: problems that need someone who already controls the server or its data folder, and ClarityNet
opened from the open internet (the [server guide](docs/server.md#remote-access) says to use a VPN).

## More

To read how ClarityNet protects your data, and its check against OWASP ASVS, see [docs/security.md](docs/security.md).
