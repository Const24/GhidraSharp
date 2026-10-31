namespace Const24.GhidraSharp.Tests.Unit;

// The lines take their shape from a real JDK 25 run with -Xlog:class+load, classes on the classpath
// from a folder with a space in its name and from one with Cyrillic letters, and classes on
// -Xbootclasspath/a, whose source the JVM prints as the path it was given, not as a URL.
public sealed class ClassLoadLogTests
{
    private const string Prefix = "[0.022s][info][class,load] Hello source: ";

    [Theory]
    [InlineData("file:/D:/work/repo/server/build/classes/", @"D:\work\repo")]
    [InlineData("file:/D:/work/with%20space/server/build/classes/", @"D:\work\with space")]
    [InlineData("file:/D:/work/%d0%ba%d0%be/server/build/classes/", "D:\\work\\\u043a\u043e")]
    [InlineData("file:/D:/WORK/repo/lib/server.jar", "D:/work/repo/")]
    [InlineData(@"D:\work\repo\server\build\classes", @"D:\work\repo")]
    [InlineData(@"D:\work\with space\server\build\classes", @"D:\work\with space")]
    [InlineData(@"D:\work\repo", @"D:\work\repo")]
    public void A_class_is_traced_to_its_folder_however_the_jvm_spelled_the_path(string source, string folder) =>
        Assert.True(ClassLoadLog.CameFrom(Prefix + source, folder));

    [Theory]
    [InlineData("file:/D:/work/repo2/server/build/classes/", @"D:\work\repo")]
    [InlineData("file:/D:/elsewhere/lib/server.jar", @"D:\work\with space")]
    [InlineData(@"D:\work\repo2\server\build\classes", @"D:\work\repo")]
    [InlineData("jrt:/java.base", @"D:\work\repo")]
    [InlineData("shared objects file", @"D:\work\repo")]
    public void A_class_from_anywhere_else_is_not(string source, string folder) =>
        Assert.False(ClassLoadLog.CameFrom(Prefix + source, folder));
}
