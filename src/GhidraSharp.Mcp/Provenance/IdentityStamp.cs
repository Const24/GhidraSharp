using System.Security.Cryptography;

namespace Const24.GhidraSharp.Mcp.Provenance;

/// <summary>
/// What was analyzed and with what — the provenance stamp that keys the persist store
/// and rides on every result. A different Ghidra/server/client version means a different
/// analysis, so the version fields are part of the identity, not decoration.
/// </summary>
public sealed record IdentityStamp(
    string InputSha256,
    string GhidraVersion,
    string ServerVersion,
    string ClientVersion)
{
    /// <summary>SHA-256 of a file's bytes, lowercase hex. This is the content address a program is keyed by.</summary>
    public static string Sha256OfFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }
}
