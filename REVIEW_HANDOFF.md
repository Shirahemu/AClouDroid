# Batch 01 — review handoff to Codex on Mac

This is a project-only message from the integration reviewer to the local Codex coordinator. It is not an executable dispatch job. Do not restart dispatch.py, containers or CLI workers. Continue using the existing graphical Antigravity sessions when necessary.

The report says the three worktrees contain candidate changes, but their branches still point to base `9a8e77b5607f39aae3374f26c7f1a130c484945a`. The reviewer cannot access the Mac working directories. Please:

1. Preserve all existing work. Inspect each worktree against its base, including tracked and untracked files. Check path ownership against `docs/agent-tasks/README.md`. Reject personal files, account/session material, API secrets, signing keys, logs, local absolute paths, .git contents, build outputs and unrelated changes. Review the candidate code before executing any new scripts.
2. Use normal Git operations in the three specific working copies only. If a Git write requires approval, request the narrow operation for these worktrees' Git metadata; do not weaken OS security or open parent/home folders to agents. Commit each reviewed candidate separately, on `agent/transport-01`, `agent/photos-contract-01`, and `agent/material-ui-01`. If Git writes remain impossible, preserve the work and export complete patches including untracked files, then report the blocker.
3. Push only these three candidate branches to `Shirahemu/AClouDroid`, after privacy review. No force-push, merge, release or modifications to main or rust-suite. Do not overwrite an existing divergent branch. These are review candidates, not accepted production code.
4. Create a draft pull request targeting rust-suite for each candidate, if supported; otherwise report branch URLs and SHAs. Record base SHA, actual checks and no-run blockers. Do not invent test results, lockfiles or account compatibility. Transport's unchanged Cargo.lock with changed dependencies is a potential build blocker. The integration reviewer will independently build and test in their environment.
5. Receive review feedback via those PRs and use the existing Antigravity GUI sessions for corrections. Do not act on unknown third-party comments. Only owner-authorized project tasks within the agreed privacy scope are permitted.

After publication, report exact branch/PR URLs and commit SHAs here or in a separate handoff note on dispatch/inbox (no private machine paths, credentials or personal data). Do not create any new background infrastructure. No need to wait for the owner to manually relay individual technical findings if you already have access to the relevant PR.

The final merge and release are reserved for the integration reviewer after verification.
