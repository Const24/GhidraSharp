namespace Const24.GhidraSharp.Tests;

/// <summary>Reads lines of the JVM's <c>-Xlog:class+load</c> output.</summary>
internal static class ClassLoadLog
{
    /// <summary>Whether the line says its class came from inside <paramref name="folder"/>.</summary>
    // A classpath source is logged as a URL, so a space or a non-ASCII character in its path arrives
    // percent-encoded. A -Xbootclasspath/a source is logged as the path itself, backslashes included,
    // and can be the folder with nothing after it, which the closing slash lets match.
    public static bool CameFrom(string line, string folder)
    {
        var source = Uri.UnescapeDataString(line).Replace('\\', '/') + "/";
        return source.Contains(folder.Replace('\\', '/').TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase);
    }
}
