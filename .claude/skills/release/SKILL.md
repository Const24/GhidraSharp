---
name: release
description: Publish a GhidraSharp release to NuGet and GitHub, with the checks that come first.
disable-model-invocation: true
---

# Publishing a release

Publishing is outward-facing and irreversible: do it on an explicit instruction, never on an ambiguous
signal. A published NuGet version is immutable: it can be unlisted, never overwritten or deleted, so a
mistake costs a new version.

## Before anything goes out, in order

- `CHANGELOG.md` has this version's section, and its heading says the date rather than `unreleased`.
- `GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx` is green on **this** build,
  so the integration tier ran rather than skipped.
- The server jar's class files read major 65 (`server/CLAUDE.md`, on `options.release`).
- `python bench/verify.py` has been re-run on **this** build: the README's correctness claim is about the
  code being published, and a report from the previous release does not support it.
- The packed assembly says `/_/src/GhidraSharp/...`, not a machine path. The packable csprojs set
  `ContinuousIntegrationBuild` for Release, and the shared core of `Directory.Build.props` keeps only its
  `GITHUB_ACTIONS` form. The mapping comes from the git checkout's root, so a Release build outside a
  checkout, such as an archive's extract, is refused: pack from a clone.
- `cd server && ./gradlew installDist distZip` comes before the pack. The server package carries whatever
  `server/build/install/ghidrasharp-server/` holds, and its pack is refused where that has no `lib/`; the
  zip is what the GitHub Release attaches.
- `dotnet pack -c Release` into a scratch folder, then install from it into a throwaway project and run
  the README quickstart, and `dotnet tool install --tool-path <scratch>` the MCP tool and speak one
  `initialize` and `tools/list` to it (D18: the install path is rehearsed, not reasoned about).
- Every commit the remote lacks is scanned for downstream terms, in its message, identity, added lines and
  file names, and the maintainer approves the result. This comes last, because a commit made after it goes
  out unread.

  ```sh
  git fetch && git -c core.quotePath=false log -p -m --text --format=fuller origin/main..HEAD | grep -a -n -i -E -f <list>
  ```

  Without `core.quotePath=false`, git escapes a non-ASCII file name and the list cannot match it. `<list>`
  is the maintainer's, and stays out of this repository because it names what must not appear here: one
  extended regular expression per line, `\bWORD\b` for a word that is a fragment of others, generic words
  left off so that a hit means something. Without it there is no scan and no publish. Save it as UTF-8 with
  no BOM: grep reads a UTF-16 list, and the first line after a BOM, as patterns that match nothing, and no
  hits then looks clean, so see it hit a line you know holds a term first. An annotated tag has a message
  and an identity of its own; read those too.

## Going out, in order

1. `dotnet nuget push` the **client** first; the `.snupkg` beside it goes with it. The server package
   depends on the client, so its dependency would not resolve otherwise.
2. `dotnet nuget push` the **server** package.
3. `dotnet nuget push` the **MCP tool** (`Const24.GhidraSharp.Mcp`), which depends on the client, not the
   server.
4. `git push` main and the `vX.Y.Z` tag.
5. Create the **GitHub Release** for that tag and attach
   `server/build/distributions/ghidrasharp-server-X.Y.Z.zip`. The README and the client's run-time error
   both send users to Releases for the server, so this step is not optional; without the `gh` CLI, use the
   web UI.
