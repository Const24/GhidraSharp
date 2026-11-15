---
paths:
  - "README.md"
  - "CHANGELOG.md"
  - "SECURITY.md"
  - "docs/**"
  - "**/CLAUDE.md"
  - ".claude/**"
---

# Which document a thing goes in

Pick by what would force the text to change.

|                                             | owns                                                                            | changes when                                              |
| ------------------------------------------- | ------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `README.md`                                 | what it is, install, one quickstart, **the list of what is bridged**, links out | the pitch, the first five minutes, or the surface changes |
| `CHANGELOG.md`                              | what changed per release, and what a consumer must fix                          | a release                                                 |
| `SECURITY.md`                               | the posture, and where to report                                                | the posture changes                                       |
| `docs/<subject>/using.md`                   | how to do a thing that is too long for the README                               | the surface changes                                       |
| `docs/<subject>/architecture.md`            | how it is built: present tense, edited in place                                 | the shape changes                                         |
| `docs/<subject>/decisions.md`               | why: append-only, `Proposed` until code confirms it                             | never; a later entry supersedes                           |
| `CLAUDE.md`, `server/CLAUDE.md`, `.claude/` | rules for whoever maintains it                                                  | a rule changes                                            |

Two subjects: [`docs/bridge/`](../../docs/bridge/) (client, wire, Java server) and
[`docs/mcp/`](../../docs/mcp/) (the agent-facing server).

**The changelog never argues, so it and the decisions do not overlap.** It states the change, says what to
do about it, and links `Bn` or `Dn` for the reasoning. A rationale kept in both rots in one of them.

**The bridged-surface list lives in the README and nowhere else.** Two lists of one thing drift, and the
README is the one an evaluator reads. A new RPC adds its line there in the commit that adds the RPC.

**The README ships inside all three NuGet packages** (`PackageReadmeFile`), and nuget.org does not resolve
repo-relative links, so a link from it to a file here is absolute:
`https://github.com/Const24/GhidraSharp/blob/main/…`. It is the only form that works in both places.
