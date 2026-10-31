namespace Const24.GhidraSharp.Tests;

/// <summary>Reads lines of the JVM's <c>-Xlog:class+load</c> output.</summary>
internal static class ClassLoadLog
{
    /// <summary>Whether the line says its class came from inside <paramref name="folder"/>.</summary>
    // A file: source is logged as a URL, so a space or a non-ASCII character in its path arrives percent-encoded.
    public static bool CameFrom(string line, string folder) =>
        Uri.UnescapeDataString(line).Contains(folder.Replace('\\', '/').TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase);
}
