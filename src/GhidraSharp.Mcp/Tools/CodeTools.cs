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
    [Description("Decompile a function to C by name or entry address; large output is truncated at a line boundary with an offset to continue.")]
    public static async Task<object> Decompile(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name (e.g. FUN_00401000) or an entry address (e.g. 0x401000).")] string nameOrAddress,
        [Description("Character offset to resume a previously truncated decompilation.")] int offset = 0,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var d = LooksLikeAddress(nameOrAddress)
            ? await s.Client.DecompileAtAsync(nameOrAddress, ct: ct).ConfigureAwait(false)
            : await s.Client.DecompileByNameAsync(nameOrAddress, ct: ct).ConfigureAwait(false);
        return new
        {
            signature = d.Signature,
            entry = d.EntryPoint,
            is_success = d.IsSuccess,
            error = d.Error,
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
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var full = detail.Equals("full", StringComparison.OrdinalIgnoreCase);
        var fd = LooksLikeAddress(nameOrAddress)
            ? await s.Client.GetFunctionAtAsync(nameOrAddress, full, ct).ConfigureAwait(false)
            : await s.Client.GetFunctionByNameAsync(nameOrAddress, full, ct).ConfigureAwait(false);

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
            name = fd.Name,
            entry = fd.EntryPoint,
            signature = fd.Signature,
            return_type = fd.ReturnType,
            calling_convention = fd.CallingConvention,
            parameters = fd.Parameters.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            locals = fd.Locals.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            callers = fd.Callers,
            decompilation = Truncate.Text(dc.CCode),
        };
    }

    [McpServerTool(Name = "listing", ReadOnly = true)]
    [Description("Disassembly listing at an address; count of 0 or less returns the whole containing function.")]
    public static async Task<object> Listing(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Start address (hex).")] string address,
        [Description("Maximum instructions; 0 or less returns the containing function.")] int count = 0,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var ins = await s.Client.GetInstructionsAsync(address, count, ct).ConfigureAwait(false);
        return ins.Select(i => new
        {
            address = i.Address,
            mnemonic = i.Mnemonic,
            text = i.Representation,
            bytes_hex = Convert.ToHexString(i.Bytes),
            length = i.Length,
        }).ToList();
    }

    // Route name-vs-address without a round trip: an entry address is "0x…" or all hex digits, whereas a
    // function name (FUN_00401000, a user label) carries non-hex characters.
    private static bool LooksLikeAddress(string value)
    {
        var t = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;
        if (t.Length == 0)
        {
            return false;
        }
        foreach (var c in t)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }
        return true;
    }
}
