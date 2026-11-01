using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only code views: decompilation, function detail, disassembly listing.</summary>
[McpServerToolType]
public sealed class CodeTools
{
    [McpServerTool(Name = "decompile", ReadOnly = true)]
    [Description("Decompile a function to C by name or entry address; large output is truncated at a line boundary with an offset to continue. The reply names the language and compiler spec it was decompiled under.")]
    public static async Task<object> Decompile(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name (e.g. FUN_00401000) or an entry address (e.g. 0x401000).")] string nameOrAddress,
        [Description("Character offset to resume a previously truncated decompilation.")] int offset = 0,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var d = await ByNameOrAddressAsync(
            nameOrAddress,
            name => s.Client.DecompileByNameAsync(name, ct: ct),
            addr => s.Client.DecompileAtAsync(addr, ct: ct)).ConfigureAwait(false);
        return new
        {
            signature = d.Signature,
            entry = d.EntryPoint,
            is_success = d.IsSuccess,
            error = d.Error,
            language = s.Language,
            compiler_spec = s.CompilerSpec,
            code = Truncate.Text(d.CCode, offset),
        };
    }

    [McpServerTool(Name = "function", ReadOnly = true)]
    [Description("Function detail by name or address: 'summary' for the prototype, 'full' to also include parameters, locals, callers and decompiled C.")]
    public static async Task<object> Function(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name or entry address.")] string nameOrAddress,
        [Description("'summary' (default) or 'full'.")] string detail = "summary",
        [Description("Character offset to resume a truncated decompilation (detail='full' only).")] int offset = 0,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var full = detail.Equals("full", StringComparison.OrdinalIgnoreCase);
        var fd = await ByNameOrAddressAsync(
            nameOrAddress,
            name => s.Client.GetFunctionByNameAsync(name, full, ct),
            addr => s.Client.GetFunctionAtAsync(addr, full, ct)).ConfigureAwait(false);

        if (!full)
        {
            return new
            {
                name = fd.Name,
                entry = fd.EntryPoint,
                signature = fd.Signature,
                return_type = fd.ReturnType,
                calling_convention = fd.CallingConvention,
            };
        }

        var dc = await s.Client.DecompileByNameAsync(fd.Name, ct: ct).ConfigureAwait(false);
        return new
        {
            language = s.Language,
            compiler_spec = s.CompilerSpec,
            name = fd.Name,
            entry = fd.EntryPoint,
            signature = fd.Signature,
            return_type = fd.ReturnType,
            calling_convention = fd.CallingConvention,
            parameters = fd.Parameters.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            locals = fd.Locals.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            callers = fd.Callers,
            decompilation = Truncate.Text(dc.CCode, offset),
        };
    }

    [McpServerTool(Name = "listing", ReadOnly = true)]
    [Description("Disassembly listing at an address; count of 0 or less reads the whole containing function. Paginated.")]
    public static async Task<object> Listing(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Start address (hex).")] string address,
        [Description("Maximum instructions to read; 0 or less reads the containing function.")] int count = 0,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 200,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var ins = await s.Client.GetInstructionsAsync(address, count, ct).ConfigureAwait(false);
        var rows = ins.Select(i => new
        {
            address = i.Address,
            mnemonic = i.Mnemonic,
            text = i.Representation,
            bytes_hex = Convert.ToHexString(i.Bytes),
            length = i.Length,
        }).ToList();
        // count<=0 means "the whole containing function", and the survey tool deliberately points at
        // the biggest ones — so this default is exactly where an unpaged dump would hurt.
        return Paginate.Of(rows, offset, limit);
    }

    // Resolve an argument that may be either a name or an address. A name of pure hex characters is
    // legal and real (dead, beef, cafe are applied names an analyst writes), so a syntactic guess
    // would silently decompile address 0xdead instead of the function called "dead". Try the name
    // first and fall back to the address: one extra round trip, only on the ambiguous input.
    private static async Task<T> ByNameOrAddressAsync<T>(
        string nameOrAddress, Func<string, Task<T>> byName, Func<string, Task<T>> byAddress)
    {
        var looksNumeric = nameOrAddress.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        if (looksNumeric)
        {
            return await byAddress(nameOrAddress).ConfigureAwait(false);
        }
        try
        {
            return await byName(nameOrAddress).ConfigureAwait(false);
        }
        catch (GhidraException) when (IsHexOnly(nameOrAddress))
        {
            return await byAddress(nameOrAddress).ConfigureAwait(false);
        }
    }

    private static bool IsHexOnly(string value)
    {
        if (value.Length == 0)
        {
            return false;
        }
        foreach (var c in value)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }
        return true;
    }
}
