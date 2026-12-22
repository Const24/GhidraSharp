---
name: add-rpc
description: Add an RPC to the gRPC bridge through every layer, in order, ending in a rebuilt server dist. Use when adding an rpc to proto/ghidrasharp.proto or changing one end to end.
---

# Adding an RPC

Miss a layer and it either does not compile or silently does nothing in the tests.

1. `proto/ghidrasharp.proto`: the rpc and its request and reply messages. Any change to what is sent, a field
   added to an existing message too, raises the wire revision by one in `WireRevisionGate.Revision` and in
   `server/src/main/resources/wire-revision`, and pins the new pair in `WireRevisionTests`, whose failure
   prints it; the changelog's section of the release in progress gives the new number in its sentence on
   `PingReply`'s `wire_revision`, a published section staying as it is, which `WireRevisionTests` holds too.
   Without the bump a released older server takes the new request and drops what it does not know.
   A revision no release has published yet, as one raised for the release in progress, stays as it is: no
   released client or server speaks it, so the change goes inside it, and only the pair is pinned again, once
   for each step that changes the proto, to the proto as the step leaves it.
2. `GhidraEngine`, the Java interface, and any result records.
3. `GhidraLibraryEngine`: the implementation against the Ghidra API, each call checked with `javap`
   against the jars first (`server/CLAUDE.md`).
4. `StubEngine`: the no-Ghidra stub.
5. `GhidraSharpServiceImpl`: proto to engine and back.
6. C#: the public record in `Model.<subject>.cs` and the async method in `GhidraClient.<subject>.cs`,
   under the subject whose group the README lists the RPC in. A request field that names a file on disk is
   sent through `GhidraClient.OnDisk`, and gets its line in `RequestPathContractTests`: a started server's
   java does not run in the caller's folder (`server/CLAUDE.md`).
7. `FakeEngine` and `FakeServer` in the tests: canned replies.
8. Tests: a Java service test, a C# contract test against the fake, and an integration test if it
   touches real Ghidra behavior.
9. The README's list of what is bridged gets the RPC's line, in the same commit.
10. Rebuild the server dist: `server/gradlew -p server installDist`, with `GHIDRA_INSTALL_DIR` set. The dist
    is a build artifact: without this step a consumer calling the RPC fails at run time with "server does not
    implement 'X'".
