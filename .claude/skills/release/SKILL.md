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

The checks are written for Git Bash, the shell Git for Windows installs, and run from the clone's root;
in cmd.exe the `./gradlew` and `NAME=value command` forms fail. The steps that go out are written for
cmd.exe, below.

- `CHANGELOG.md` has this version's section, and its heading says the date, as `## X.Y.Z — YYYY-MM-DD`
  does, rather than `not published`.
- `GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx` is green on **this** build,
  so the integration tier ran rather than skipped. `(cd server && ./gradlew writeServerArgs)` comes before
  it: a fresh clone has no argfile, and the forced run then fails on that missing prerequisite.
- The server jar's class files read major 65 (`server/CLAUDE.md`, on `options.release`).
- `python bench/verify.py` has been re-run on **this** build: the README's correctness claim is about the
  code being published, and a report from the previous release does not support it.
- The packed assembly says `/_/src/GhidraSharp/...`, not a machine path. The packable csprojs set
  `ContinuousIntegrationBuild` for Release, and the shared core of `Directory.Build.props` keeps only its
  `GITHUB_ACTIONS` form. The mapping comes from the git checkout's root, so a Release build outside a
  checkout, such as an archive's extract, is refused: pack from a clone.
- `(cd server && ./gradlew installDist distZip)` comes before the pack. The server package carries whatever
  `server/build/install/ghidrasharp-server/` holds, and its pack is refused where that has no `lib/`; the
  zip is what the GitHub Release attaches.
- `dotnet pack -c Release` into a scratch folder, then install from it into a throwaway project and run
  the README quickstart, and `dotnet tool install --tool-path <scratch>` the MCP tool and speak one
  `initialize` and `tools/list` to it (D18: the install path is rehearsed, not reasoned about).
- Every commit the remote lacks is scanned for downstream terms, in its message, identity, added lines and
  file names, and the maintainer approves the result. This comes last, because a commit made after it goes
  out unread.

  `<list>` is the maintainer's, and stays out of this repository because it names what must not appear
  here. Without it there is no scan and no publish. It is in the form the maintainer's pre-push hook
  reads: one .NET regular expression per line, case-sensitive unless it starts with `(?i)`, with blank
  lines and `#` comments skipped. grep cannot take that form as it is: under `grep -E -f` a blank line
  matches every line, and a line starting with `(?i)` matches none. So the scan first derives an
  extended-regex list from it, then sees a sentinel, text that one of its patterns is known to match, hit,
  and only then scans:

  ```sh
  sed -e '1s/^\xEF\xBB\xBF//' -e 's/^[[:space:]]*//' -e '/^#/d' -e 's/^(?i)//' -e 's/[[:space:]]*$//' -e '/^$/d' <list> > <scratch>/terms.ere
  echo '<sentinel>' | grep -a -i -E -f <scratch>/terms.ere
  git fetch && git -c core.quotePath=false log -p -m --text --format=fuller origin/main..HEAD | grep -a -n -i -E -f <scratch>/terms.ere
  ```

  The derivation drops a BOM, which would turn the first line into a pattern that matches nothing, trims
  each line, and drops the blank and `#` lines and a leading `(?i)`; under `-i` every pattern then matches
  in any case, so a hit from a case-sensitive pattern may be one the hook would pass, and is read like
  any other. The patterns are kept to what .NET and grep read alike: literal text, `\bWORD\b` for a word
  that is a fragment of others, classes, alternation, groups and quantifiers; generic words are left off
  so that a hit means something. Save the list as UTF-8: grep reads a UTF-16 one as patterns that match
  nothing, and no hits then looks clean, which is what the sentinel catches. Without
  `core.quotePath=false`, git escapes a non-ASCII file name and the list cannot match it. An annotated tag
  has a message and an identity of its own; read those too.

## Going out, in order

The maintainer runs these steps in cmd.exe at the clone's root, and pushes the packages the install
rehearsal used. The three `set` lines are filled in first; every command after them runs unchanged:

```bat
set VERSION=X.Y.Z
set PACK=FULL-PATH-OF-THE-SCRATCH-PACK-FOLDER
set NUGET_API_KEY=PASTE-THE-KEY-HERE
```

1. `dotnet nuget push` the **client** first; the `.snupkg` beside it goes with it. The server package
   depends on the client, so its dependency would not resolve otherwise.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

2. `dotnet nuget push` the **server** package.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.Server.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

3. `dotnet nuget push` the **MCP tool** (`Const24.GhidraSharp.Mcp`). As a tool package it bundles the
   client it was built with and declares no NuGet dependency, so it waits on neither push before it.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.Mcp.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

4. `git push` main and the `vX.Y.Z` tag.

   ```bat
   git push origin main v%VERSION%
   ```

5. Create the **GitHub Release** for that tag and attach
   `server/build/distributions/ghidrasharp-server-X.Y.Z.zip`. The README and the client's run-time error
   both send users to Releases for the server, so this step is not optional; without the `gh` CLI, use the
   web UI.
