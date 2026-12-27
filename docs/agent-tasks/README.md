# External agent dispatch — Rust suite, batch 01

The three assignments in this directory are independent. They are explicitly not a release authorization. The integration branch is `rust-suite`; never change `main`. Treat `docs/RUST_SUITE.md` and `docs/PRIVACY.md` as the current architecture and privacy authority; the older Go/Kotlin implementation and `docs/AGENTS.md` are reference evidence, not permission to carry old exceptions into Rust.

| Task | Branch | Owned paths |
| --- | --- | --- |
| Transport | `agent/transport-01` | `rust-core/crates/icloud-transport/`, workspace Cargo manifest and lock |
| Photos protocol evidence | `agent/photos-contract-01` | `docs/protocol/photos/` only |
| Material 3 UI library | `agent/material-ui-01` | `android-suite/design/`, standalone `android-suite/` Gradle project and its own tests/configuration |

## Security and workflow shared by all agents

- Work from a fresh checkout of the public fork and create the assigned branch. Do not open a parent directory or an existing checkout containing real account material. No real iCloud login, private session, photos, system contacts, keychain access, signing keys, SDK/API credentials, or personal logs. Do not read other folders, networked personal services, environment secrets, credential stores or home-directory configuration. Only use the public checkout and ordinary build tooling/dependency repositories. No new third-party runtime data endpoints, telemetry, analytics or remote configuration.
- Use an OS sandbox when available. Do not grant full disk access or automatically approve arbitrary shell commands. Any setup requiring elevated permissions is a blocker, not a reason to bypass the safeguards.
- Read the relevant existing code and tests, establish baseline, implement and exercise edge cases. Do not weaken existing privacy checks, test assertions, lint, CI or dependencies to achieve a passing build. No placeholders, fabricated protocol claims, test credentials derived from real records, binary downloads in the commit, or production test-endpoint exceptions.
- Keep scope strict. Do not edit other agents' paths, old `app/` or `go-core/`. No automatic merge, publication, signing, release or pushes. Record a local commit of the reviewed source changes only; provide actual commands, exit statuses, test cases and limitations. The maintainer verifies the diff and pushes the branch after review. Report missing environment or access transparently.
- Use synthetic fixtures with obviously fake IDs and signed-query values; never include real cookies/tokens. The original license and attribution must be preserved.

## Launch on the Mac

Use separate fresh clones, not a shared working directory. With the official Antigravity CLI installed and already authenticated, run the following in **three separate Terminal tabs**, selecting one task per tab. Each task starts in interactive mode so permission prompts can be reviewed. Alternatively, open the resulting task directory in the Antigravity desktop app and submit the prompt shown after the commands.

```sh
mkdir -p "$HOME/acloudroid-agent-batch01"
cd "$HOME/acloudroid-agent-batch01"
git clone --single-branch --branch rust-suite https://github.com/Shirahemu/AClouDroid.git transport
cd transport
git switch -c agent/transport-01
agy --sandbox --mode accept-edits -i "Read docs/agent-tasks/README.md and docs/agent-tasks/01-transport.md completely; execute only that assignment."
```

```sh
mkdir -p "$HOME/acloudroid-agent-batch01"
cd "$HOME/acloudroid-agent-batch01"
git clone --single-branch --branch rust-suite https://github.com/Shirahemu/AClouDroid.git photos-contract
cd photos-contract
git switch -c agent/photos-contract-01
agy --sandbox --mode accept-edits -i "Read docs/agent-tasks/README.md and docs/agent-tasks/02-photos-contract.md completely; execute only that assignment."
```

```sh
mkdir -p "$HOME/acloudroid-agent-batch01"
cd "$HOME/acloudroid-agent-batch01"
git clone --single-branch --branch rust-suite https://github.com/Shirahemu/AClouDroid.git material-ui
cd material-ui
git switch -c agent/material-ui-01
agy --sandbox --mode accept-edits -i "Read docs/agent-tasks/README.md and docs/agent-tasks/03-material-ui.md completely; execute only that assignment."
```

Run command blocks in a shell configured to stop on failures (e.g. `bash -e`); do not run a later command after a failed clone or switch. Do not reuse existing destination directories. Check `command -v agy` first; if not installed, use the desktop app with the same fresh clone and final quoted prompt. OS sandbox effectiveness depends on the installed CLI/platform. Google account limits and costs are separate and depend on the plan and selected model; this workflow does not request any paid API keys or bypass limits.

## Handoff

The agent must report branch name, base SHA, commit SHA, changed files, actual checks and residual risks. Inspect `git status --short`, `git show --stat HEAD` and `git diff rust-suite...HEAD` from that checkout. Only after personally checking that the diff contains no confidential data, push the corresponding branch to the public fork with `git push -u origin HEAD`. Report the branch URL to the integration reviewer. No direct or automatic merge: reviewer independently builds, audits and integrates into `rust-suite` only after the gates pass.
