# Use Verqod with AI coding agents

Verqod is a Swift library, not a Model Context Protocol (MCP) server. Claude Code, Codex and Google Antigravity can help you integrate a library into a local macOS repository without granting an agent control of your signing identity or live application data.

1. Open the macOS app project and a local checkout of Verqod in the coding agent's local workspace.
2. Read [the integration guide](INTEGRATION.md) and [the security model](../SECURITY.md), then run the harmless independent consumer example.
3. Use the following implementation request in your coding agent. Do not provide an Apple signing certificate, profile, private release key, live user vault or user data.

```text
Review the source and tests of this exact Verqod revision and my macOS host.
Create an isolated synthetic host example using the local Swift package.
Add a user-triggered Install & Restart flow with a nonblocking check,
an admission/drain boundary that covers existing sensitive tasks, and
a manual signed-download fallback for unsupported or recovery-needed states.
Keep the app and helper identities separate; do not weaken platform
signing, entitlement, manifest, archive, checkpoint or peer verification.
Do not publish anything or request production credentials. Test a fake-key
host, refusal/denial, healthy startup, crash and rollback; report exact
commands, evidence and any unverified production requirements.
```

The same prompt works in Claude Code, Codex, Cursor or Antigravity. You do not need a separate Verqod MCP connector. Verqod is new: test the result with a signed build of your own app before you publish it.
