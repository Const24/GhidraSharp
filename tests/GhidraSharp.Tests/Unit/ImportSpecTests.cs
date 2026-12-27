using System.Reflection;
using Const24.GhidraSharp.Mcp;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class ImportSpecTests
{
    // One of each type an option has, as a caller states it.
    private static readonly object[] Stated =
    [
        "stated",
        new[] { new MemoryPlanEntry("io", "0xffff8000", "0x1000", "rw") },
        new Dictionary<string, bool> { ["Stack"] = false },
        new[] { new ContextEntry("vle", 1) },
    ];

    // An open that states one thing alone opens the import made with it. Taken for an open that states nothing, it would be answered
    // with the first import or the journal's placement, and no word that what it stated was dropped (D123). The options come from
    // the type, so that one added later is asked too.
    [Fact]
    public void Each_option_stated_alone_is_a_statement()
    {
        var nothing = new ImportSpec(null, null, null);
        // The compiler is no option: the import's own is read back and kept, and no caller states one (D67).
        var options = typeof(ImportSpec).GetProperties()
            .Where(property => property.Name is not (nameof(ImportSpec.IsEmpty) or nameof(ImportSpec.CompilerSpec)))
            .ToList();

        Assert.True(nothing.IsEmpty);
        Assert.True((nothing with { CompilerSpec = "default" }).IsEmpty);
        Assert.Contains(options, option => option.Name == nameof(ImportSpec.SeedFile));
        Assert.Empty(options.Where(option => Stating(option).IsEmpty).Select(option => option.Name));
    }

    private static ImportSpec Stating(PropertyInfo option)
    {
        var value = Array.Find(Stated, option.PropertyType.IsInstanceOfType);
        Assert.True(value is not null, $"{option.Name} is a {option.PropertyType}, which this test has no value of");
        var spec = new ImportSpec(null, null, null);
        option.SetValue(spec, value);
        return spec;
    }
}
