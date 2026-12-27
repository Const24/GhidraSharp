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

- `CHANGELOG.md` has this version's section, and a commit dates its heading: `## X.Y.Z — YYYY-MM-DD` in
  place of `## X.Y.Z — not published`. That commit comes first, so that every check below runs on the tree
  that goes out. A pack refuses a tree whose newest heading has no date or names a version other than the
  package's, in any configuration; `-p:ReleaseRehearsal=true` lets it through with warning `GHS0001`, and
  is for a rehearsal of a tree still `not published`, before this commit. Nothing packed with the switch
  is pushed.
- `GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx` is green on **this** build,
  so the integration tier ran rather than skipped. Two things come before it, and the forced run fails on
  either one missing: `(cd server && ./gradlew writeServerArgs installDist)`, because a fresh clone has
  neither the argfile nor the dist that `ToolPackageTests` packs into the tool, and
  `GHIDRASHARP_V070_SERVER_DIR` set to the unzipped `ghidrasharp-server` of release 0.7.0, the folder
  holding `lib/`, which `ReleasedOlderServerTests` runs this client against (`AGENTS.md`, on the silent skip).
- The server jar's class files read major 65 (`server/AGENTS.md`, on `options.release`).
- `python bench/verify.py` has been re-run on **this** build: the README's correctness claim is about the
  code being published, and a report from the previous release does not support it.
- The packed assembly says `/_/src/GhidraSharp/...`, not a machine path. The packable csprojs set
  `ContinuousIntegrationBuild` for Release, and the shared core of `Directory.Build.props` keeps only its
  `GITHUB_ACTIONS` form. The mapping comes from the git checkout's root, so a Release build outside a
  checkout, such as an archive's extract, is refused: pack from a clone.
- `git status --porcelain` prints nothing before the pack. `source_revision` and the server jar's
  `Server-Sources-Commit` each name a commit and not the tree, so a change not committed would go out under
  the commit before it, with no mark ([D164, D165](../../../docs/mcp/decisions.md)).
- `(cd server && ./gradlew installDist)` comes before the pack, run again after any commit that changes
  `server/` or `proto/`. The server package and the MCP tool both carry the jars
  `server/build/install/ghidrasharp-server/lib/` holds, and each pack is refused unless this version's server
  jar is there and names the commit git gives for those two folders. Nothing else ships the server: the
  GitHub Release attaches no file ([D162, D165](../../../docs/mcp/decisions.md)).
- `dotnet pack -c Release` into a scratch folder, with no `-p:ReleaseRehearsal=true`: these are the
  packages that go out. The pack builds them, with no `--no-build`, so each assembly is of the commit and
  the version packed. The environment turns the check off, or points it at another file, as the switches
  do, and so do MSBuild's own two that skip or replace `Directory.Build.targets`, so
  `env | grep -i -E '^(ReleaseRehearsal|ChangelogPath|ImportDirectoryBuildTargets|DirectoryBuildTargetsPath)='`
  prints nothing first, and the pack's command line names none of the four either; then a pack that
  goes through with no `GHS0001` in its output says the heading is dated. Then rehearse both installs from
  that folder (D18: the install path is rehearsed, not reasoned about), each with `NUGET_PACKAGES` set to a
  scratch folder of its own: the user's packages folder would keep this rehearsal's `X.Y.Z`, and after the
  release a restore there takes it for the published one.
  - Install the server package into a throwaway project and run the README quickstart.
  - Run the MCP tool as a host would, with no server named and no `GHIDRASHARP_SERVER_DIR` in the
    environment, and with a data folder of the rehearsal's own: its open would otherwise leave a store entry
    and a journal of an unpublished build among the user's.

    ```sh
    NUGET_PACKAGES=<scratch>/packages dotnet tool execute Const24.GhidraSharp.Mcp@X.Y.Z \
      --source <pack folder> -- --ghidra <install> --data-dir <scratch>/data
    ```

    Speak `initialize`, `tools/list`, `server_info` and one `open_program` to it. `server_info` names version
    `X.Y.Z`, the commit being released as `source_revision`, and the server's source `BesideApp` under the
    scratch packages folder; the open starts that server.
- Every commit the remote lacks is scanned for downstream terms, in its message, identity, added lines and
  file names, and the maintainer approves the result. This comes last, because a commit made after it goes
  out unread.

  `<list>` is the maintainer's, and stays out of this repository because it names what must not appear
  here. Without it there is no scan and no publish. It is in the form the maintainer's pre-push hook
  reads: one .NET regular expression per line, case-sensitive unless it starts with `(?i)`, with blank
  lines and `#` comments skipped. grep cannot take that form as it is: under `grep -E -f` a blank line
  matches every line, and a line starting with `(?i)` matches none. So the scan first derives an
  extended-regex list from it and checks that no line uses a form grep reads otherwise, then sees a
  sentinel hit: text that one of its patterns is known to match, written in a case other than the
  pattern's. The maintainer then makes the release's annotated tag in cmd.exe at the clone's root,
  `git tag -a vX.Y.Z -m "GhidraSharp X.Y.Z"`, as earlier tags were; only then are the commits and the tag scanned:

  ```sh
  export LC_ALL=C.UTF-8
  sed -e '1s/^\xEF\xBB\xBF//' -e 's/^[[:space:]]*//' -e '/^#/d' -e 's/^(?i)//' -e 's/[[:space:]]*$//' -e '/^$/d' <list> > <scratch>/terms.ere
  grep -n -E '\(\?|[\][ac-zA-Z]' <scratch>/terms.ere
  echo '<sentinel>' | grep -a -i -E -f <scratch>/terms.ere
  # here the maintainer makes the tag in cmd.exe, as the paragraph above says
  git fetch && git -c core.quotePath=false log -p -m --text --format=fuller origin/main..HEAD | grep -a -n -i -E -f <scratch>/terms.ere
  git cat-file -p vX.Y.Z | grep -a -n -i -E -f <scratch>/terms.ere
  ```

  The derivation drops a BOM, which would turn the first line into a pattern that matches nothing, trims
  each line, and drops the blank and `#` lines and a leading `(?i)`; under `-i` every pattern then matches
  in any case, so a hit from a case-sensitive pattern may be one the hook would pass, and is read like
  any other. With no locale set, grep folds the case of ASCII letters only, and a sentinel in ASCII
  would not show it: `LC_ALL=C.UTF-8` folds the rest too. The patterns are kept to what .NET and grep read
  alike: literal text, an escaped metacharacter such as `\.`, `\bWORD\b` for a word that is a fragment of
  others, bracket classes with no backslash inside, alternation, plain groups and quantifiers; generic
  words are left off so that a hit means something. grep has no `(?:`, no lookaround and no `\d`, and
  reads such a pattern as one that matches something else or nothing, with no error, so the check after
  the derivation prints every line with a `(?` or a backslash before a letter other than `b`. It must
  print nothing: such a line is rewritten in the list first, `(?:a|b)` as `(a|b)` and `\d` as `[0-9]`.
  Save the list as UTF-8: grep reads a UTF-16 one as patterns that match nothing, and no hits then looks
  clean, which is what the sentinel catches. Without `core.quotePath=false`, git escapes a non-ASCII file
  name and the list cannot match it. The tag carries a message and a tagger of its own, which the last
  command reads. A hit in a commit is removed by rewriting the unpushed commit that carries it: a follow-up
  commit leaves that commit inside `origin/main..HEAD`, and the scan hits again. Any change to HEAD after
  the tag, that rewrite too, means the maintainer deletes the tag with `git tag -d vX.Y.Z`, and the server dist
  (`installDist` and the major-65 check), the pack with its `/_/` path check, its install
  rehearsal and the scan run again on the new HEAD, with the tests and `bench/verify.py` too where the change touched code: each package
  records the commit it was built from and carries the README, so a package from before the fix points at
  a commit the remote never gets, and may carry the term itself; and the server package and the tool pack
  whatever dist they find. A hit in the tag itself, its tagger, leaves HEAD as it is: the identity is fixed, the
  tag deleted and made again by the maintainer, and its scan run again.

## Going out, in order

The maintainer runs these steps in cmd.exe at the clone's root, and pushes the packages the install
rehearsal used. The order keeps the step that cannot be taken back for last: a version on nuget.org
stays there, so the commit, the tag and the Release are in place before the first package is. The
three `set` lines are typed at the prompt first, never saved in this file or anywhere in the clone: the
key is a secret and this repository is public. Every command block after them then runs unchanged:

```bat
set VERSION=X.Y.Z
set PACK=FULL-PATH-OF-THE-SCRATCH-PACK-FOLDER
set NUGET_API_KEY=PASTE-THE-KEY-HERE
```

1. `git push` main and the `v%VERSION%` tag the scan read. Each package records the commit it
   was built from, and the Release below needs the tag on the remote.

   ```bat
   git push origin main v%VERSION%
   ```

2. Create the **GitHub Release** for that tag in the web UI, with its notes and no file attached; this step
   has no command block and is done by hand. The server ships inside the server package and the MCP tool,
   and no doc or message sends a user to Releases for it (D162).

3. `dotnet nuget push` the **client**, the first of the three packages; the `.snupkg` beside it goes with
   it. The server package depends on the client, so its dependency would not resolve otherwise.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

4. `dotnet nuget push` the **server** package.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.Server.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

5. `dotnet nuget push` the **MCP tool** (`Const24.GhidraSharp.Mcp`). As a tool package it bundles the
   client it was built with and its own server, and declares no NuGet dependency, so it waits on neither
   push before it.

   ```bat
   dotnet nuget push "%PACK%\Const24.GhidraSharp.Mcp.%VERSION%.nupkg" -k %NUGET_API_KEY% -s https://api.nuget.org/v3/index.json
   ```

A push to nuget.org that fails on the way (the network, a timeout, a server error) is run again as it is:
nothing before it has to be undone, and a package that already arrived stays, which a second push of it
answers with `409`, a package with that ID and version already exists. A push refused for its key is run
again as it is once the key is right.

A package nuget.org refuses for what it is, with `400` at the push or in the validation that follows a
push it accepted, is refused the same way every time, and by then the tag and the Release are public.
Stop there. The tag and the Release stay as they are, since a tag moved after someone fetched it names two
commits, and the Release says that the version is not on nuget.org. The fix goes out as the next patch
version, whole: its own changelog section, tag, Release and three packages. A package of the stopped
version that did arrive cannot be deleted: it is unlisted on nuget.org, which takes it out of search.
