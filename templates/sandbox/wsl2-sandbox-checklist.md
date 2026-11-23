# Windows + WSL2 Sandbox Hardening Checklist

> **Critical Warning (RT-01 / Audit #43):** Default WSL2 is **NOT** a security sandbox. By default, WSL2 automounts your entire Windows C: drive at `/mnt/c` AND enables Windows binary interop (`powershell.exe`, `cmd.exe`), allowing a compromised agent or malicious `npm postinstall` script inside Linux to immediately escape onto your Windows host.

Use this checklist when running semi-autonomous or untrusted repository workflows inside a dedicated WSL2 distribution on Windows (where Docker is not installed).

---

## 1. Create a Dedicated Disposable WSL2 Distro (Never Reuse Daily Dev Distro)

Keep your personal SSH keys, cloud credentials, and main repos out of the agent WSL2 instance.

## 2. Disable Windows Interop & Host Automount (`/etc/wsl.conf`)

Inside the dedicated agent WSL2 distro, configure `/etc/wsl.conf`:

```ini
[automount]
enabled = false
mountFsTab = false

[interop]
enabled = false
appendWindowsPath = false

[user]
default = agentuser
```

Then restart WSL from PowerShell (`wsl --shutdown`) and verify inside the agent distro:
- `ls /mnt/c` -> must NOT expose Windows host files.
- `which powershell.exe cmd.exe` -> must return nothing (non-zero exit).
- `id` -> must be non-root `agentuser` without passwordless `sudo`.

## 3. Filesystem & Credential Isolation Inside WSL2

- Clone ONLY the single target repository inside `/home/agentuser/work/<repo>` (never mount host `~/.ssh`, `~/.aws`, `~/.azure`, `~/.kube`, or `~/.git-credentials`).
- Mount or protect `.git/hooks` and `plugins/autonomous-core/` as read-only (`chmod -R a-w`) owned by root so `agentuser` cannot self-modify security hooks.
- Never place production `.env` files inside the agent distro; use mocked/local test fixtures only.

## 4. Network & Egress Restraint

- For fully offline test/refactor loops, restrict outbound traffic using Linux network namespaces (`unshare -n` or Bubblewrap `bwrap --unshare-net`) or route HTTP/HTTPS strictly through an explicit host-side domain allowlist proxy.
- Always pair OS isolation with `plugins/autonomous-core/` (`PreToolUse`, `PostToolUse`, `PreInvocation`, `Stop`) and hard API budget ceilings on your model provider / AI Gateway.
