using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// Ghidra compiles a script as a Java source file, so its class must be named after the file. Inline
/// text used to be written to a name containing a fresh guid, which no caller could match — every
/// inline script failed to compile, whatever it contained.
/// </summary>
public sealed class InlineScriptTests
{
    private const string Generated = "GhsInline_test";

    [Fact]
    public void A_bare_statement_becomes_a_runnable_class_named_after_its_file()
    {
        var (fileName, source) = ScriptTools.PrepareInline("println(currentProgram.getName());", Generated);

        Assert.Equal(Generated + ".java", fileName);
        Assert.Contains($"public class {Generated} extends GhidraScript", source, StringComparison.Ordinal);
        Assert.Contains("public void run() throws Exception", source, StringComparison.Ordinal);
        Assert.Contains("println(currentProgram.getName());", source, StringComparison.Ordinal);
    }

    [Fact]
    public void A_complete_script_with_a_base_class_we_cannot_wrap_says_so()
    {
        // Wrapping it would put a public class inside run(), and javac would complain about the
        // modifier — pointing nowhere near the actual problem.
        var ex = Assert.Throws<McpException>(() => ScriptTools.PrepareInline("""
            public class Sweep extends HeadlessAnalyzer {
                public void run() throws Exception { println("x"); }
            }
            """, Generated));

        Assert.Contains("Sweep", ex.Message, StringComparison.Ordinal);
        Assert.Contains("HeadlessAnalyzer", ex.Message, StringComparison.Ordinal);
        Assert.Contains("scriptPath", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GhidraScript")]
    [InlineData("HeadlessScript")]
    public void A_complete_class_keeps_its_own_name_and_body(string baseClass)
    {
        var script = $$"""
            import ghidra.app.script.{{baseClass}};

            public class CountFunctions extends {{baseClass}} {
                @Override
                public void run() throws Exception {
                    println("" + currentProgram.getFunctionManager().getFunctionCount());
                }
            }
            """;

        var (fileName, source) = ScriptTools.PrepareInline(script, Generated);

        Assert.Equal("CountFunctions.java", fileName);
        Assert.Equal(script, source);
    }

    // The reported failure: hoisting stopped at the first comment line, so a snippet opening with "// what this
    // does" left every import after it inside run(), which javac reports as the generated class not being found.
    [Theory]
    [InlineData("")]
    [InlineData("// count the functions\n")]
    public void An_import_at_the_head_of_a_snippet_is_lifted_above_the_generated_class(string lead)
    {
        var (_, source) = ScriptTools.PrepareInline(
            lead + "import ghidra.program.model.listing.Function;\nprintln(\"hi\");\n", Generated);

        var importAt = source.IndexOf("import ghidra.program.model.listing.Function;", StringComparison.Ordinal);
        var classAt = source.IndexOf("public class", StringComparison.Ordinal);
        Assert.InRange(importAt, 0, classAt);
    }

    [Fact]
    public void An_import_below_the_code_is_refused_by_name()
    {
        // Java has nowhere to put it, so this cannot be fixed by hoisting — only said clearly. Left to
        // javac it comes back as "the class could not be found", naming the generated class.
        var ex = Assert.Throws<McpException>(() => ScriptTools.PrepareInline("""
            println("hi");
            import ghidra.program.model.listing.Function;
            """, Generated));

        Assert.Contains("import ghidra.program.model.listing.Function;", ex.Message, StringComparison.Ordinal);
        Assert.Contains("before the code", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_package_line_is_dropped_because_the_script_compiles_from_a_scratch_directory()
    {
        var (_, source) = ScriptTools.PrepareInline("""
            package com.example;
            println("hi");
            """, Generated);

        Assert.DoesNotContain("package ", source, StringComparison.Ordinal);
        Assert.Contains("println(\"hi\");", source, StringComparison.Ordinal);
    }
}
