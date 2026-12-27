# AClouDroid agent inbox

The project lead can assign work from ChatGPT using the GitHub connector. Create a new UTF-8 JSON file at `dispatch/tasks/<id>.json` on `dispatch/inbox`. Use a unique lowercase ID of up to 48 characters (letters, digits and hyphens). The IDs `transport`, `photos-contract` and `material-ui` are reserved for batch 01. Write the full assignment into the JSON string.

```json
{
  "slot": "photos-contract",
  "base": "9a8e77b5607f39aae3374f26c7f1a130c484945a",
  "prompt": "Your assignment here."
}
```

The supported slots are `transport`, `photos-contract` and `material-ui`, with ownership and privacy rules from `docs/agent-tasks/README.md`. Pin the commit to a revision of `rust-suite` that the dispatcher can verify. Use a new ID to revise or retry an assignment. Inbox writers must be trusted project leads. Restrict branch writes to them and disable force pushes before enabling unattended intake. This repository and all queue text are public. Include only project material approved for publication.

The dispatcher stages a reviewed result in `agent/dispatch/<id>`. For batch 01, the original three branch names apply. After the maintainer manually reviews and pushes the result, use a draft pull request targeting `rust-suite` for review. Include the task ID, base SHA, result SHA, changed paths, actual verification commands and limitations. Report blocked work in the project review discussion. There is no automatic merge.
