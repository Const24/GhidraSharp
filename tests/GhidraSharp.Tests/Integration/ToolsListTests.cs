using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What an agent is told before its first call, read from a real server process over real stdio. Needs no
/// Ghidra: nothing starts a JVM until a program opens. A parameter attribute that the SDK ignored would
/// still compile, so the schema it produces is the only thing worth asserting on.
/// </summary>
public sealed class ToolsListTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_option_advertises_the_values_it_takes()
    {
        var tools = await ToolsAsync();

        Assert.Equal(["summary", "full", "calls"], Values(tools, "function", "detail"));
        Assert.Equal(["up", "down", "path"], Values(tools, "call_graph", "direction"));
        Assert.Equal(["to", "from", "function"], Values(tools, "xrefs", "direction"));
        // One set of names for both, so a name carried from one to the other is not refused (D118): the four a reply
        // names first, then their other spellings, and the null find_bytes takes for an encoding left out (D160).
        Assert.Equal(EncodingSpellings, Values(tools, "read_string", "encoding"));
        Assert.Equal([.. EncodingSpellings, null], Values(tools, "find_bytes", "encoding"));
        Assert.Equal(["Eol", "Pre", "Post", "Plate", "Repeatable"], Values(tools, "comment", "commentType"));
        Assert.Equal(["listing", "bytes", null], Values(tools, "instruction_census", "walk"));
        // The values of a list are its entries': on the list itself they would refuse every list sent.
        var kinds = Properties(tools.Single(t => t.Name == "flow_gaps")).GetProperty("kinds");
        Assert.False(kinds.TryGetProperty("enum", out _));
        Assert.Equal(
            ["unresolved_computed_jump", "unresolved_call_site", "undecodable_flow_target", "call_into_no_function",
             "flow_into_instruction", "misaligned_instruction"],
            kinds.GetProperty("items").GetProperty("enum").EnumerateArray().Select(v => v.GetString()));
        Assert.Equal(
            [1, 2, 4, 8],
            Properties(tools.Single(t => t.Name == "find_values")).GetProperty("size").GetProperty("enum")
                .EnumerateArray().Select(v => v.GetInt32()));
    }

    // An array's values are those of each entry: on the array itself the enum would refuse every array a caller sends.
    [Fact]
    public async Task An_option_that_takes_several_values_advertises_them_on_its_entries()
    {
        var kinds = Properties((await ToolsAsync()).Single(t => t.Name == "markup_history")).GetProperty("kinds");

        Assert.False(kinds.TryGetProperty("enum", out _), kinds.GetRawText());
        Assert.Equal("string", kinds.GetProperty("items").GetProperty("type").GetString());
        Assert.Equal(
            Const24.GhidraSharp.Mcp.Markup.HistoryFilter.KnownKinds,
            kinds.GetProperty("items").GetProperty("enum").EnumerateArray().Select(v => v.GetString()));
    }

    // The four names a reply gives, then the other spellings the descriptions name for them.
    private static readonly string[] EncodingSpellings =
        ["ascii", "utf-8", "utf-16le", "utf-16be", "utf8", "utf16le", "utf16be", "utf-16", "utf16"];

    // A client that validates a call against the schema sends only what the enum lists, whatever the tool behind it
    // would take: each spelling the docs promise for an encoding is listed, the one read_string took in 0.7.0 too (D160).
    [Theory]
    [InlineData("read_string")]
    [InlineData("find_bytes")]
    public async Task Each_encoding_spelling_the_docs_promise_validates_against_the_schema(string tool)
    {
        var schema = Properties((await ToolsAsync()).Single(t => t.Name == tool)).GetProperty("encoding");

        Assert.All(EncodingSpellings, spelling => Assert.True(Validates(schema, spelling), spelling));
        // Case is folded by the tool and promised to nobody, and a validator that passed everything would hide a lost name.
        Assert.False(Validates(schema, "UTF-8"));
        Assert.False(Validates(schema, "latin1"));
    }

    // The default is what a client sends when it fills a call in from the schema, and what a strict one checks the
    // schema itself by. find_bytes leaves encoding null, which the SDK keeps out of an enum (D160).
    [Fact]
    public async Task Each_option_with_an_enum_validates_its_own_default()
    {
        // A required option states no default, so it has none to validate.
        var options = (from tool in await ToolsAsync("--dangerously-allow-scripts")
                       from option in Properties(tool).EnumerateObject()
                       where option.Value.TryGetProperty("enum", out _) && option.Value.TryGetProperty("default", out _)
                       select (Name: $"{tool.Name}.{option.Name}", Schema: option.Value)).ToList();

        Assert.All(options, option => Assert.True(Validates(option.Schema, option.Schema.GetProperty("default")), option.Name));
        // The one whose default is null is among them, or the rule above was held on strings alone.
        Assert.Contains(options, option => option.Schema.GetProperty("default").ValueKind == JsonValueKind.Null);
    }

    private static bool Validates(JsonElement schema, string value) => Validates(schema, JsonSerializer.SerializeToElement(value));

    // The JSON Schema keywords an option's schema uses, and a refusal to judge by one this does not read.
    private static bool Validates(JsonElement schema, JsonElement value)
    {
        foreach (var keyword in schema.EnumerateObject())
        {
            var holds = keyword.Name switch
            {
                "type" => keyword.Value.ValueKind == JsonValueKind.Array
                    ? keyword.Value.EnumerateArray().Any(type => Is(value, type.GetString()))
                    : Is(value, keyword.Value.GetString()),
                "enum" => keyword.Value.EnumerateArray().Any(listed => JsonElement.DeepEquals(listed, value)),
                "description" or "default" => true,
                _ => throw new InvalidOperationException($"the validator does not read '{keyword.Name}'"),
            };
            if (!holds)
            {
                return false;
            }
        }

        return true;
    }

    private static bool Is(JsonElement value, string? type) => type switch
    {
        "string" => value.ValueKind == JsonValueKind.String,
        "integer" => value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out _),
        "null" => value.ValueKind == JsonValueKind.Null,
        _ => throw new InvalidOperationException($"the validator does not read the type '{type}'"),
    };

    [Fact]
    public async Task Every_limit_states_its_ceiling()
    {
        var tools = await ToolsAsync();

        var limits = tools
            .Where(t => Properties(t).TryGetProperty("limit", out _))
            .Select(t => (t.Name, Description: Properties(t).GetProperty("limit").GetProperty("description").GetString()!))
            .ToList();

        // A scan that saw nothing would pass the line below for ever.
        Assert.Contains(limits, l => l.Name == "list_functions");
        Assert.Contains(limits, l => l.Name == "find_strings");
        // instruction_census bounds three lists by its limit, and a hundred rows of each are what a host shows whole.
        Assert.Contains(limits, l => l.Name == "instruction_census");
        Assert.All(
            limits,
            l => Assert.Contains(l.Name == "instruction_census" ? "at most 100;" : "at most 1000", l.Description, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Every_schema_says_it_takes_nothing_but_its_options()
    {
        var tools = await ToolsAsync();

        Assert.Equal(Listed.Length, tools.Count);
        Assert.All(tools, t => Assert.False(t.JsonSchema.GetProperty("additionalProperties").GetBoolean(), t.Name));

        // And each entry an option holds, such as one of open_program's memoryPlan.
        var entries = tools
            .SelectMany(t => Properties(t).EnumerateObject().SelectMany(p => Entries(p.Value)).Select(entry => (Tool: t.Name, Schema: entry)))
            .ToList();
        Assert.Contains(entries, e => e.Tool == "open_program");
        Assert.All(entries, e => Assert.True(
            e.Schema.TryGetProperty("additionalProperties", out var closed) && closed.ValueKind == JsonValueKind.False, e.Tool));
    }

    // The schemas with properties of their own inside an option's, at any depth.
    private static IEnumerable<JsonElement> Entries(JsonElement schema)
    {
        var inside = schema.TryGetProperty("items", out var items) ? Entries(items) : [];
        return schema.TryGetProperty("properties", out var properties)
            ? inside.Append(schema).Concat(properties.EnumerateObject().SelectMany(p => Entries(p.Value)))
            : inside;
    }

    // Every tool a server lists with scripts off, in ordinal order. A tool added or gone changes this line on purpose,
    // and the test below then says which counts and lists in the docs still name the old set.
    private static readonly string[] Listed =
    [
        "analyze", "anchors", "bookmark", "call_arguments", "call_graph", "clear_data", "close_program", "comment", "compare_bytes", "data_at",
        "data_type", "decode", "decompile", "decompile_all", "define_function", "define_pointed_functions", "define_struct", "exports",
        "field_access", "find_bytes", "find_strings", "find_undefined_code", "find_values", "flow_gaps", "function",
        "function_fingerprint", "function_fingerprints", "imports", "instruction_census", "instruction_detail", "list_bookmarks",
        "list_comments", "list_data", "list_functions", "list_languages", "list_programs", "list_store", "list_symbols", "listing",
        "markup_history", "memory_map", "open_program", "read_bytes", "read_string", "rename", "replay_markup",
        "save_program", "server_info", "set_type", "survey_program", "transfer_markup", "verify_image", "xrefs",
    ];

    // A gated capability is not listed at all when it is off (Program.cs), so a refusal is not all that keeps it away.
    [Fact]
    public async Task The_tools_listed_are_these_and_run_script_only_with_scripts_allowed()
    {
        Assert.Equal(Listed, Names(await ToolsAsync()));
        Assert.Equal([.. Listed.Append("run_script").Order(StringComparer.Ordinal)], Names(await ToolsAsync("--dangerously-allow-scripts")));
    }

    private readonly record struct Hints(bool? ReadOnly, bool? Destructive, bool? Idempotent, bool? OpenWorld)
    {
        // One line per hint that differs, as the protocol spells it: a collection assert cuts each entry short of the value.
        internal IEnumerable<string> DifferFrom(Hints table, string tool)
        {
            (string Hint, bool? Sent, bool? Table)[] pairs =
            [
                ("readOnlyHint", ReadOnly, table.ReadOnly),
                ("destructiveHint", Destructive, table.Destructive),
                ("idempotentHint", Idempotent, table.Idempotent),
                ("openWorldHint", OpenWorld, table.OpenWorld),
            ];
            return pairs.Where(p => p.Sent != p.Table).Select(p => $"{tool}: {p.Hint} is {Said(p.Sent)}, and the table has {Said(p.Table)}");
        }

        private static string Said(bool? hint) => hint switch { true => "true", false => "false", null => "absent" };
    }

    private static readonly Hints Reads = new(true, false, true, false);

    // What each tool does, as (readOnly, destructive, idempotent, openWorld), decided by hand (D159): a tool added takes
    // its row here before it ships, so none goes out on the protocol's defaults, which say destructive and open world.
    private static readonly Dictionary<string, Hints> Declared = new(StringComparer.Ordinal)
    {
        ["analyze"] = new(false, true, false, false),
        ["anchors"] = Reads,
        ["bookmark"] = new(false, true, true, false),
        ["call_arguments"] = Reads,
        ["call_graph"] = Reads,
        ["clear_data"] = new(false, true, true, false),
        ["close_program"] = new(false, true, true, false),
        ["comment"] = new(false, true, true, false),
        ["compare_bytes"] = Reads,
        ["data_at"] = Reads,
        ["data_type"] = Reads,
        ["decode"] = Reads,
        ["decompile"] = Reads,
        ["decompile_all"] = new(false, false, true, false),
        ["define_function"] = new(false, true, true, false),
        ["define_pointed_functions"] = new(false, true, true, false),
        ["define_struct"] = new(false, true, true, false),
        ["exports"] = Reads,
        ["field_access"] = Reads,
        ["find_bytes"] = Reads,
        ["find_strings"] = Reads,
        ["find_undefined_code"] = Reads,
        ["find_values"] = Reads,
        ["flow_gaps"] = Reads,
        ["function"] = Reads,
        ["function_fingerprint"] = Reads,
        ["function_fingerprints"] = new(false, false, true, false),
        ["imports"] = Reads,
        ["instruction_census"] = Reads,
        ["instruction_detail"] = Reads,
        ["list_bookmarks"] = Reads,
        ["list_comments"] = Reads,
        ["list_data"] = Reads,
        ["list_functions"] = Reads,
        ["list_languages"] = Reads,
        ["list_programs"] = Reads,
        ["list_store"] = Reads,
        ["list_symbols"] = Reads,
        ["listing"] = Reads,
        ["markup_history"] = Reads,
        ["memory_map"] = Reads,
        ["open_program"] = new(false, false, false, false),
        ["read_bytes"] = new(false, false, true, false),
        ["read_string"] = Reads,
        ["rename"] = new(false, true, true, false),
        ["replay_markup"] = new(false, true, true, false),
        ["run_script"] = new(false, true, false, true),
        ["save_program"] = new(false, true, true, false),
        ["server_info"] = new(false, false, true, false),
        ["set_type"] = new(false, true, true, false),
        ["survey_program"] = Reads,
        ["transfer_markup"] = new(false, true, true, false),
        ["verify_image"] = Reads,
        ["xrefs"] = Reads,
    };

    // A hint left out reaches a host as the protocol's default, not as nothing: save_program and server_info, which declared
    // none, were read as destructive, not idempotent and open world, and every other tool but run_script as open world.
    [Fact]
    public async Task Every_tool_declares_all_four_hints_as_the_table_gives_them()
    {
        var tools = await ToolsAsync("--dangerously-allow-scripts");

        var sent = tools.ToDictionary(
            t => t.Name,
            t => t.ProtocolTool.Annotations is { } a ? new Hints(a.ReadOnlyHint, a.DestructiveHint, a.IdempotentHint, a.OpenWorldHint) : default,
            StringComparer.Ordinal);

        Assert.Equal(Declared.Keys.Order(StringComparer.Ordinal), sent.Keys.Order(StringComparer.Ordinal));
        var differing = sent.OrderBy(s => s.Key, StringComparer.Ordinal).SelectMany(s => s.Value.DifferFrom(Declared[s.Key], s.Key)).ToList();
        Assert.True(differing.Count == 0, string.Join(Environment.NewLine, differing));
    }

    private static readonly string[] CountingDocs = ["README.md", "docs/mcp/architecture.md", "docs/mcp/using.md"];

    // using.md had no list_store, and the README counted 30 tools beside 32 in the code: nothing held the docs to the list.
    // An ordinal is run_script's place, the last tool, which the README gave as a 44th beside 46.
    [Fact]
    public void The_docs_count_and_list_the_tools_a_server_lists()
    {
        var root = RepoLayout.Root;
        Prerequisite.Require(root is not null, "needs this checkout's docs, beside the source this test was built from");
        var withScripts = Listed.Length + 1;

        var counts = (from doc in CountingDocs
                      let text = File.ReadAllText(Path.Combine(root!, doc))
                      from m in Regex.Matches(text, @"\b(\d+) tools\b|\b(\d+) with (?:scripts|`run_script`)|\b(\d+)(?:st|nd|rd|th) tool\b").Cast<Match>()
                      let scripts = !m.Groups[1].Success
                      let said = int.Parse(m.Groups[m.Groups[3].Success ? 3 : scripts ? 2 : 1].Value, System.Globalization.CultureInfo.InvariantCulture)
                      where said != (scripts ? withScripts : Listed.Length)
                      select $"{doc} says '{m.Value}', and a server lists {(scripts ? withScripts : Listed.Length)}").ToList();
        Assert.Empty(counts);

        // The bulleted list under "## The tools", up to the paragraph after it.
        var usage = File.ReadAllText(Path.Combine(root!, "docs", "mcp", "using.md"));
        var section = Regex.Match(usage, @"^## The tools\r?\n\r?\n((?:[- ].*\r?\n)+)", RegexOptions.Multiline);
        Assert.True(section.Success, "docs/mcp/using.md has no list under '## The tools'");
        var named = Regex.Matches(section.Groups[1].Value, "`([a-z_]+)`").Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal);
        Assert.Equal(Listed.Append("run_script").Order(StringComparer.Ordinal), named);
    }

    // The changelog told a user of 0.7 that a server lists 46 tools in about 75 KB, beside 49 in 85: three docs were held
    // to the list, and not the one a user reads before an update.
    [Fact]
    public async Task The_changelog_says_how_many_tools_a_server_lists_and_how_large_the_list_is()
    {
        var root = RepoLayout.Root;
        Prerequisite.Require(root is not null, "needs this checkout's docs, beside the source this test was built from");
        var said = Regex.Match(
            File.ReadAllText(Path.Combine(root!, "CHANGELOG.md")),
            @"`tools/list` lists (\d+) tools, (\d+) without `--dangerously-allow-scripts`,\*\* where 0\.7\.0 listed 31 and 30, and its result grows\s+from about 20 KB of JSON to about (\d+) KB");
        Assert.True(said.Success, "CHANGELOG.md has no line on what tools/list lists");
        static int Number(Group group) => int.Parse(group.Value, System.Globalization.CultureInfo.InvariantCulture);

        var tools = await ToolsAsync("--dangerously-allow-scripts");
        // The result as the wire carries it: each tool, a comma between two, inside {"tools":[ and ]}.
        var bytes = tools.Sum(t => JsonSerializer.SerializeToUtf8Bytes(t.ProtocolTool, ModelContextProtocol.McpJsonUtilities.DefaultOptions).Length)
            + tools.Count - 1 + """{"tools":[]}""".Length;

        Assert.Equal((Listed.Length + 1, Listed.Length), (Number(said.Groups[1]), Number(said.Groups[2])));
        // About: a description reworded moves the size by less than this, and a tool added by more.
        Assert.InRange(bytes / 1000.0, Number(said.Groups[3]) - 2.5, Number(said.Groups[3]) + 2.5);
    }

    // architecture.md kept its count right through four new tools and named none of them: a count holds no list.
    [Fact]
    public void The_architecture_names_every_tool_in_a_group_and_every_flag()
    {
        var root = RepoLayout.Root;
        Prerequisite.Require(root is not null, "needs this checkout's docs, beside the source this test was built from");
        var text = File.ReadAllText(Path.Combine(root!, "docs", "mcp", "architecture.md"));

        var groups = Regex.Match(text, @"^The tools, by group:\r?\n\r?\n((?:[- ].*\r?\n)+)", RegexOptions.Multiline);
        Assert.True(groups.Success, "docs/mcp/architecture.md has no list under 'The tools, by group:'");
        var named = Regex.Matches(groups.Groups[1].Value, "`([a-z_]+)`").Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal);
        Assert.Equal(Listed.Append("run_script").Order(StringComparer.Ordinal), named);

        var configuration = Regex.Match(text, @"^## Configuration\r?\n(.*?)(?=^## |\z)", RegexOptions.Multiline | RegexOptions.Singleline);
        Assert.True(configuration.Success, "docs/mcp/architecture.md has no '## Configuration' section");
        var flags = McpOptions.Flags.Select(f => f.Name).Except(["--version", "--help"]);
        Assert.DoesNotContain(flags, f => !configuration.Groups[1].Value.Contains($"`{f}`", StringComparison.Ordinal));
    }

    private static List<string> Names(IList<McpClientTool> tools) => [.. tools.Select(t => t.Name).Order(StringComparer.Ordinal)];

    // A caller who sends an option under the name a description gives it is refused when that name is the
    // reply-field spelling: data_at said as_type, and the schema takes asType. program_id is the field
    // open_program returns the id in, and the descriptions that say it name that value.
    [Fact]
    public async Task Each_description_names_an_option_as_the_schema_takes_it()
    {
        var tools = await ToolsAsync();

        var options = (from t in tools
                       from p in Properties(t).EnumerateObject()
                       let snake = Regex.Replace(p.Name, "(?<=[a-z0-9])([A-Z])", "_$1").ToLowerInvariant()
                       where snake != p.Name && snake != "program_id"
                       select (Tool: t, Option: p.Name, Snake: snake)).ToList();
        var misnamed = options
            .Where(o => Descriptions(o.Tool).Any(text => Regex.IsMatch(text, $@"\b{o.Snake}\b")))
            .Select(o => $"{o.Tool.Name} says {o.Snake} for {o.Option}")
            .ToList();

        // A scan that read no options would pass the line below for ever.
        Assert.Contains(options, o => o.Tool.Name == "data_at" && o.Option == "asType");
        Assert.Empty(misnamed);
    }

    // open_program said that entry.decoded false on a defaulted entry "means the image does not open with code". An image
    // that opens with another language's code answers false too, and true was read as the proof it never was (D170).
    [Fact]
    public async Task Open_program_says_of_entry_decoded_only_that_an_instruction_of_the_language_decodes_there()
    {
        var description = (await ToolsAsync()).Single(t => t.Name == "open_program").Description;

        Assert.DoesNotContain("does not open with code", description, StringComparison.Ordinal);
        Assert.Contains("or its code is another language's", description, StringComparison.Ordinal);
        Assert.Contains("true is no proof of code", description, StringComparison.Ordinal);
    }

    // Both told a caller that the slot answers nothing, which was true of the number the field held and of no slot (D271).
    [Fact]
    public async Task Imports_and_xrefs_say_what_xrefs_on_a_slot_gives()
    {
        var tools = await ToolsAsync();

        foreach (var name in new[] { "imports", "xrefs" })
        {
            var description = tools.Single(t => t.Name == name).Description;
            Assert.Contains("xrefs on it gives the instructions that read it, and not the calls through a stub", description, StringComparison.Ordinal);
            Assert.DoesNotContain("returns nothing", description, StringComparison.Ordinal);
            Assert.DoesNotContain("no incoming references", description, StringComparison.Ordinal);
        }
    }

    // Two counts of one list differ by the imports that are no function, and neither text said which counts what (D273).
    [Fact]
    public async Task Open_program_and_imports_say_what_their_two_counts_leave_apart()
    {
        var tools = await ToolsAsync();

        Assert.Contains(
            "external_functions counts the imports that are functions, the rows of imports with is_function true",
            tools.Single(t => t.Name == "open_program").Description,
            StringComparison.Ordinal);
        Assert.Contains(
            "is_function is false for imported data and for an import Ghidra made no function of, so total can be more than " +
            "external_functions in open_program",
            tools.Single(t => t.Name == "imports").Description,
            StringComparison.Ordinal);
    }

    // Its next_offset read as the rest of the report, and after a pass that wrote it led to none of that pass's rows.
    [Fact]
    public async Task Replay_markup_says_to_page_a_dry_run_and_where_what_a_wet_one_replaced_is_read()
    {
        var description = (await ToolsAsync()).Single(t => t.Name == "replay_markup").Description;

        Assert.Contains(
            "Read the rows of a dry run, a page at a time: every page is a whole pass, and after one that wrote, a later page finds " +
            "its writes existing, which has no row. What that one replaced past its first page is then read in markup_history: a " +
            "conflict's value on a line with actor replay, and a value_replaced one, which the journal held already, among the old " +
            "and new values of its lines there.",
            description,
            StringComparison.Ordinal);
    }

    // A field on a row alone tells a reader nothing of why it is there (D274).
    [Theory]
    [InlineData("function")]
    [InlineData("call_graph")]
    public async Task What_a_callee_with_no_instruction_carries_is_in_the_description(string tool)
    {
        var description = (await ToolsAsync()).Single(t => t.Name == tool).Description;

        Assert.Contains("code_unit on a callee", description, StringComparison.Ordinal);
        Assert.Contains(
            "says that no instruction starts there: data or undefined bytes, a target read out of a table and not code",
            description,
            StringComparison.Ordinal);
    }

    // Every other test of these options calls the C# method, which a parameter the SDK left out of the schema still
    // reaches, while a client knows only what tools/list says (D166, D167, D171).
    [Theory]
    [InlineData("run_script", "expectReadOnly", "boolean", "false", "Refuse the run when the program is writable")]
    [InlineData("open_program", "asImported", "boolean", "false", "as its import left it")]
    [InlineData("open_program", "placementFrom", "string", "null", "under placement_taken which of them were taken")]
    [InlineData("transfer_markup", "includeMatched", "boolean", "false", "every matched function that no other row is of")]
    public async Task Each_option_new_in_0_8_0_is_in_the_schema_with_its_type_and_default(
        string tool, string option, string type, string defaultJson, string described)
    {
        var schema = Properties((await ToolsAsync("--dangerously-allow-scripts")).Single(t => t.Name == tool)).GetProperty(option);

        var declared = schema.GetProperty("type");
        Assert.Contains(
            type,
            declared.ValueKind == JsonValueKind.Array ? declared.EnumerateArray().Select(t => t.GetString()) : [declared.GetString()]);
        Assert.Equal(defaultJson, schema.GetProperty("default").GetRawText());
        Assert.Contains(described, schema.GetProperty("description").GetString(), StringComparison.Ordinal);
    }

    // Ignored, each of these answers as if the option had not been given: a summary, a comment in the wrong
    // slot, references in the other direction.
    [Theory]
    [InlineData("function", "details", "full", "detail")]
    [InlineData("function", "Detail", "full", "detail")]
    [InlineData("comment", "comment_type", "Pre", "commentType")]
    [InlineData("xrefs", "dir", "from", "direction")]
    public async Task An_option_under_an_unknown_name_is_refused_and_the_real_names_given(
        string tool, string wrongName, string value, string realName)
    {
        await using var client = await StartAsync();

        var arguments = RealArguments(tool);
        arguments[wrongName] = value;

        var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);

        Assert.True(reply.IsError);
        var text = Text(reply);
        Assert.Contains($"'{wrongName}'", text, StringComparison.Ordinal);
        Assert.Contains(realName, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_tool_with_no_options_refuses_one_too()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync(
            "list_programs", new Dictionary<string, object?> { ["verbose"] = "true" }, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("'verbose'", Text(reply), StringComparison.Ordinal);
    }

    // The control: names it does take get past the check, and fail on what they name.
    [Fact]
    public async Task The_real_names_get_through()
    {
        await using var client = await StartAsync();

        Assert.NotEqual(true, (await client.CallToolAsync("list_programs", cancellationToken: Ct)).IsError);

        var arguments = RealArguments("function");
        arguments["detail"] = "full";
        var reply = await client.CallToolAsync("function", arguments, cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.Contains("no program", Text(reply), StringComparison.Ordinal);

        // A list of the values its entries take is taken, and the call fails on the program it names.
        var listed = new Dictionary<string, object?> { ["programId"] = "no_such_program", ["kinds"] = new[] { "call_into_no_function" } };
        reply = await client.CallToolAsync("flow_gaps", listed, cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.Contains("no program", Text(reply), StringComparison.Ordinal);

        reply = await client.CallToolAsync("open_program", OpenStatingAnEntryWith("fileOffset"), cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.DoesNotContain("has no option", Text(reply), StringComparison.Ordinal);

        // An entry binds its fields in any case, so the check that stands in front of it lets FileOffset through too.
        reply = await client.CallToolAsync("open_program", OpenStatingAnEntryWith("FileOffset"), cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.DoesNotContain("has no option", Text(reply), StringComparison.Ordinal);
    }

    // function_fingerprint refused asEntry as an option it does not have, where decompile takes it.
    [Fact]
    public async Task Function_fingerprint_takes_asEntry()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync(
            "function_fingerprint",
            new Dictionary<string, object?> { ["programId"] = "no_such_program", ["address"] = "0x1000", ["asEntry"] = true },
            cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.DoesNotContain("has no option", Text(reply), StringComparison.Ordinal);
        Assert.Contains("no program", Text(reply), StringComparison.Ordinal);
    }

    // An entry of an option dropped a field it does not have, as the tool drops an option: file_offset, which is how a reply
    // spells the field (D55), left an unmapped range with no bytes.
    [Fact]
    public async Task A_field_of_an_entry_under_an_unknown_name_is_refused_and_the_real_names_given()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync("open_program", OpenStatingAnEntryWith("file_offset"), cancellationToken: Ct);

        Assert.True(reply.IsError);
        // In the shape an option is refused in, the nearest named too (D229).
        Assert.Matches(
            @"^An error occurred invoking 'open_program': 'open_program' has no option 'file_offset' in memoryPlan\[0\] \(nearest: 'fileOffset'\); it takes [a-zA-Z, ]+ there$",
            Text(reply));
    }

    // A call that left out an option the tool needs was answered in the SDK's words, an ArgumentException naming a required
    // parameter, and one with no arguments at all went past the check unread (D241).
    [Fact]
    public async Task Each_required_option_left_out_is_refused_in_the_shape_an_unknown_one_is()
    {
        await using var client = await StartAsync("--dangerously-allow-scripts");
        var differing = new List<string>();
        var asked = new List<string>();

        foreach (var tool in await client.ListToolsAsync(cancellationToken: Ct))
        {
            var required = Required(tool.JsonSchema);
            var takes = string.Join(", ", Properties(tool).EnumerateObject().Select(p => p.Name));
            var calls = required
                .Select(left => (Left: new List<string> { left }, Arguments: (Dictionary<string, object?>?)required
                    .Where(name => name != left)
                    .ToDictionary(name => name, name => (object?)Element(Sample(Properties(tool).GetProperty(name))))))
                // And the call that gives no arguments at all.
                .Append((Left: required, Arguments: (Dictionary<string, object?>?)null))
                .Where(call => call.Left.Count > 0);
            foreach (var (left, arguments) in calls)
            {
                var expected = $"An error occurred invoking '{tool.Name}': '{tool.Name}' needs option{(left.Count == 1 ? "" : "s")} " +
                    $"{Joined(left)}; it takes {takes}";
                var reply = await client.CallToolAsync(tool.Name, arguments, cancellationToken: Ct);
                asked.Add($"{tool.Name}: {string.Join(" ", left)}");
                if (reply.IsError != true || Text(reply) != expected)
                {
                    differing.Add($"{tool.Name} without {string.Join(" and ", left)}: {Text(reply)}");
                }
            }
        }

        Assert.Contains("listing: address", asked);
        Assert.Contains("listing: programId address", asked);
        Assert.True(differing.Count == 0, string.Join(Environment.NewLine, differing));
    }

    // A required option given as null binds no value either.
    [Fact]
    public async Task A_required_option_given_as_null_is_refused_as_left_out()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync(
            "listing", new Dictionary<string, object?> { ["programId"] = "no_such_program", ["address"] = null }, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Matches(@"^An error occurred invoking 'listing': 'listing' needs option 'address'; it takes [a-zA-Z, ]+$", Text(reply));
    }

    // An entry's field left out was bound as its default: a plan's range with no start was taken with none, a struct's
    // field with no offset at 0, and a context entry with no value as 0 (D241).
    [Fact]
    public async Task Each_required_field_of_an_entry_left_out_is_refused_in_the_shape_an_unknown_one_is()
    {
        await using var client = await StartAsync();
        var entries = (from tool in await client.ListToolsAsync(cancellationToken: Ct)
                       from option in Properties(tool).EnumerateObject()
                       where option.Value.TryGetProperty("items", out var items) && items.TryGetProperty("properties", out _)
                       select (Tool: tool, Option: option.Name, Entry: option.Value.GetProperty("items"))).ToList();
        // What each entry needs, as the schema shows a client, or the scan below read nothing.
        Assert.Equal(
            ["decode.context: register value", "define_struct.fields: offset type", "open_program.context: register value",
             "open_program.memoryPlan: name start size permissions"],
            entries.Select(e => $"{e.Tool.Name}.{e.Option}: {string.Join(" ", Required(e.Entry))}").Order(StringComparer.Ordinal));
        var differing = new List<string>();

        foreach (var (tool, option, entry) in entries)
        {
            var takes = string.Join(", ", entry.GetProperty("properties").EnumerateObject().Select(p => p.Name));
            foreach (var left in Required(entry))
            {
                // Second in its list, after an entry that has everything: the refusal names where it stands.
                var partial = (JsonObject)Sample(entry)!;
                partial.Remove(left);
                var arguments = Required(tool.JsonSchema).ToDictionary(name => name, name => (object?)Element(Sample(Properties(tool).GetProperty(name))));
                arguments[option] = Element(new JsonArray(Sample(entry), partial));
                var expected = $"An error occurred invoking '{tool.Name}': '{tool.Name}' needs option '{left}' in {option}[1]; it takes {takes} there";

                var reply = await client.CallToolAsync(tool.Name, arguments, cancellationToken: Ct);

                if (reply.IsError != true || Text(reply) != expected)
                {
                    differing.Add($"{tool.Name}.{option} without {left}: {Text(reply)}");
                }
            }
        }
        Assert.True(differing.Count == 0, string.Join(Environment.NewLine, differing));

        // A field given as null is left out too, and one in another case is given, as the entry binds it in any case: past
        // the check, that call fails on the program it names.
        Assert.Matches(
            @"needs option 'start' in memoryPlan\[0\]; it takes",
            Text(await client.CallToolAsync("open_program", OpenStatingAPlanEntry(""" "start": null, """), cancellationToken: Ct)));
        var cased = Text(await client.CallToolAsync("open_program", OpenStatingAPlanEntry(""" "Start": "0x90000", """), cancellationToken: Ct));
        Assert.DoesNotContain("needs option", cased, StringComparison.Ordinal);
        Assert.Contains("no_such_program", cased, StringComparison.Ordinal);
    }

    private static Dictionary<string, object?> OpenStatingAPlanEntry(string start) => new()
    {
        ["program"] = "no_such_program",
        ["memoryPlan"] = JsonElement.Parse($$"""[{"name": "mirror", {{start}} "size": "0x10", "permissions": "r"}]"""),
    };

    private static JsonElement Element(JsonNode? node) => JsonElement.Parse(node?.ToJsonString() ?? "null");

    private static List<string> Required(JsonElement schema) =>
        schema.TryGetProperty("required", out var required) ? [.. required.EnumerateArray().Select(name => name.GetString()!)] : [];

    private static string Joined(List<string> names) =>
        names.Count == 1 ? $"'{names[0]}'" : $"{string.Join(", ", names[..^1].Select(n => $"'{n}'"))} and '{names[^1]}'";

    // A value of the type a schema names, which the check reads for being there and nothing more; an entry with every
    // field it needs.
    private static JsonNode? Sample(JsonElement schema)
    {
        var declared = schema.TryGetProperty("type", out var type)
            ? type.ValueKind == JsonValueKind.Array ? type.EnumerateArray().Select(t => t.GetString()).FirstOrDefault(t => t != "null") : type.GetString()
            : null;
        return declared switch
        {
            "integer" or "number" => JsonValue.Create(1),
            "boolean" => JsonValue.Create(true),
            "array" => new JsonArray(Sample(schema.GetProperty("items"))),
            "object" => new JsonObject(Required(schema).Select(name =>
                KeyValuePair.Create(name, Sample(schema.GetProperty("properties").GetProperty(name))))),
            _ => JsonValue.Create("no_such_program"),
        };
    }

    [Fact]
    public async Task A_volatile_that_is_no_boolean_is_refused_and_a_boolean_gets_through()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync("open_program", OpenStatingVolatileAs("\"yes\""), cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.DoesNotContain("no_such_program", Text(reply), StringComparison.Ordinal);

        reply = await client.CallToolAsync("open_program", OpenStatingVolatileAs("true"), cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.Contains("no_such_program", Text(reply), StringComparison.Ordinal);
    }

    // A context value past 2^63-1 failed in the deserializer, naming a type and a JSON path, before any refusal of ours ran.
    // Written with a fraction or an exponent, or past a signed 128-bit value, a number still fails there, as the value's
    // description says.
    [Fact]
    public async Task A_context_value_in_digits_binds_as_a_signed_128_bit_number_and_one_the_wire_cannot_carry_is_refused_by_its_entry()
    {
        await using var client = await StartAsync();
        var decode = (await client.ListToolsAsync(cancellationToken: Ct)).Single(t => t.Name == "decode");
        var value = Properties(decode).GetProperty("context").GetProperty("items").GetProperty("properties").GetProperty("value");
        Assert.Equal("integer", value.GetProperty("type").GetString());

        async Task<string> CalledWithAsync(string tool, string number)
        {
            var arguments = new Dictionary<string, object?>
            {
                ["context"] = JsonElement.Parse($$"""[{"register": "vle", "value": {{number}}}]"""),
            };
            if (tool == "decode")
            {
                arguments["programId"] = "no_such_program";
                arguments["address"] = "0x0";
            }
            else
            {
                arguments["program"] = "no_such_program";
            }
            var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);
            Assert.True(reply.IsError);
            return Text(reply);
        }

        // The widest value the wire carries binds, and the call goes on to fail on the program it names.
        Assert.Contains("no_such_program", await CalledWithAsync("decode", "18446744073709551615"), StringComparison.Ordinal);
        Assert.Contains("no_such_program", await CalledWithAsync("open_program", "18446744073709551615"), StringComparison.Ordinal);
        foreach (var tool in new[] { "decode", "open_program" })
        {
            Assert.Contains("context entry 'vle': value 18446744073709551616 is past 64 bits", await CalledWithAsync(tool, "18446744073709551616"), StringComparison.Ordinal);
            Assert.Contains("context entry 'vle': value -1 is below zero", await CalledWithAsync(tool, "-1"), StringComparison.Ordinal);
            // The bound the description and the decision state: 2^127-1 reaches the entry, and 2^127 and 1e3 do not.
            Assert.Contains(
                "context entry 'vle': value 170141183460469231731687303715884105727 is past 64 bits",
                await CalledWithAsync(tool, "170141183460469231731687303715884105727"),
                StringComparison.Ordinal);
            foreach (var unread in new[] { "170141183460469231731687303715884105728", "1e3", "1.0" })
            {
                var said = await CalledWithAsync(tool, unread);
                Assert.Contains("$[0].value", said, StringComparison.Ordinal);
                Assert.DoesNotContain("context entry", said, StringComparison.Ordinal);
            }
        }
    }

    private static Dictionary<string, object?> OpenStatingVolatileAs(string json) => new()
    {
        ["program"] = "no_such_program",
        ["memoryPlan"] = JsonElement.Parse(
            $$"""[{"name": "io", "start": "0xffffe000", "size": "0x100", "permissions": "rw", "volatile": {{json}}}]"""),
    };

    private static Dictionary<string, object?> OpenStatingAnEntryWith(string offsetName) => new()
    {
        ["program"] = "no_such_program",
        ["memoryPlan"] = JsonElement.Parse(
            $$"""[{"name": "mirror", "start": "0x90000", "size": "0x10", "permissions": "r", "{{offsetName}}": "0x20"}]"""),
    };

    [Fact]
    public async Task An_id_this_process_does_not_know_is_refused_with_where_known_binaries_are_listed()
    {
        await using var client = await StartAsync();

        var arguments = RealArguments("function");
        arguments["detail"] = "full";
        var reply = await client.CallToolAsync("function", arguments, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("list_store", Text(reply), StringComparison.Ordinal);
    }

    // A second place in one call goes by its role (D228), and so does a call instruction asked in place of a function (D233).
    // Each is a place an option's first clause names, so a change to the list is a change to the rule.
    private static readonly string[] RoleNamedPlaces =
    [
        "call_arguments.callSite", "compare_bytes.otherAddress", "open_program.baseAddress", "open_program.entryPoint",
        "open_program.memoryPlan[].fileOffset",
    ];

    // The parameter rule (D228): a place a caller names is address, a range start and end, and no name says what the
    // value may be. The first clause of a description says what the value is, so an option it calls a place, under any
    // other name, is held here before a caller has to guess it: nameOrAddress, a location or an at.
    [Fact]
    public async Task An_option_naming_one_place_is_address_and_a_second_place_goes_by_its_role()
    {
        var placesNamedOtherwise = new List<string>();
        var namesSayingWhatItMayBe = new List<string>();
        foreach (var tool in await ToolsAsync("--dangerously-allow-scripts"))
        {
            EachOption(tool.Name, tool.JsonSchema, (path, name, option) =>
            {
                var description = option.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "";
                if (TakesText(option) && NamesAPlace(FirstClause(description)) && name is not ("address" or "start" or "end"))
                {
                    placesNamedOtherwise.Add(path);
                }
                if ((name.Contains("address", StringComparison.OrdinalIgnoreCase) && name != "address")
                    || Regex.IsMatch(name, "[a-z](?:Or|And)[A-Z]"))
                {
                    namesSayingWhatItMayBe.Add(path);
                }
            });
        }

        Assert.Equal(RoleNamedPlaces, placesNamedOtherwise.Order(StringComparer.Ordinal));
        Assert.Empty(namesSayingWhatItMayBe.Except(RoleNamedPlaces));
    }

    private static void EachOption(string at, JsonElement schema, Action<string, string, JsonElement> visit)
    {
        if (!schema.TryGetProperty("properties", out var properties))
        {
            return;
        }
        foreach (var option in properties.EnumerateObject())
        {
            visit($"{at}.{option.Name}", option.Name, option.Value);
            if (option.Value.TryGetProperty("items", out var entries))
            {
                EachOption($"{at}.{option.Name}[]", entries, visit);
            }
        }
    }

    private static bool TakesText(JsonElement option) =>
        new[] { option, option.TryGetProperty("items", out var entries) ? entries : default }
            .Where(schema => schema.ValueKind == JsonValueKind.Object && schema.TryGetProperty("type", out _))
            .Select(schema => schema.GetProperty("type"))
            .Any(type => type.ValueKind == JsonValueKind.Array
                ? type.EnumerateArray().Any(t => t.GetString() == "string")
                : type.GetString() == "string");

    // What the value is comes before how it is read, and "e.g." ends no clause.
    private static string FirstClause(string description) =>
        Regex.Split(description.Replace("e.g.", "eg", StringComparison.Ordinal), @"[.;:](?:\s|$)")[0];

    private static bool NamesAPlace(string clause) =>
        Regex.IsMatch(clause, @"\baddress\b", RegexOptions.IgnoreCase) || clause.StartsWith("Where ", StringComparison.Ordinal);

    // 0.7.0 published nameOrAddress on decompile and function, and addressOrCurrentName on rename. A call in that spelling
    // still binds (D223), and tools/list names address alone, so no client learns the older name from it (D228).
    [Theory]
    [InlineData("decompile", "nameOrAddress")]
    [InlineData("function", "nameOrAddress")]
    [InlineData("rename", "addressOrCurrentName")]
    public async Task A_name_0_7_0_published_still_binds_and_tools_list_names_address_alone(string tool, string older)
    {
        await using var client = await StartAsync();
        var schema = Properties((await client.ListToolsAsync(cancellationToken: Ct)).Single(t => t.Name == tool));
        Assert.True(schema.TryGetProperty("address", out _));
        Assert.False(schema.TryGetProperty(older, out _));

        var arguments = new Dictionary<string, object?> { ["programId"] = "no_such_program", [older] = "f" };
        if (tool == "rename")
        {
            arguments["name"] = "g";
        }
        var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("no program", Text(reply), StringComparison.Ordinal);
    }

    // Taken as one of them, the other would be dropped as the filter drops nothing else (D38).
    [Fact]
    public async Task A_name_0_7_0_published_given_with_address_is_refused()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync(
            "decompile",
            new Dictionary<string, object?> { ["programId"] = "no_such_program", ["address"] = "0x1000", ["nameOrAddress"] = "f" },
            cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("'decompile' takes 'address', and 'nameOrAddress' is 0.7.0's name for it", Text(reply), StringComparison.Ordinal);
    }

    // The six names callers reached for in the field, each on the tool it was sent to: the two the parameter rule gave
    // those tools bind (D228), and each other is refused in the one shape, naming the option the tool takes for it (D229).
    [Theory]
    [InlineData("list_functions", "nameContains", "'nameFilter'")]
    [InlineData("listing", "start", "'address'")]
    [InlineData("find_values", "value", "'min' and 'max'")]
    [InlineData("rename", "address", null)]
    [InlineData("decompile", "address", null)]
    [InlineData("call_graph", "nameOrAddress", "'address'")]
    public async Task Each_name_callers_guessed_binds_or_is_refused_naming_the_option_taken_for_it(string tool, string guess, string? nearest)
    {
        await using var client = await StartAsync();
        var arguments = new Dictionary<string, object?> { ["programId"] = "no_such_program", [guess] = "0x1000" };
        if (tool == "rename")
        {
            arguments["name"] = "g";
        }

        var text = Text(await client.CallToolAsync(tool, arguments, cancellationToken: Ct));

        if (nearest is null)
        {
            Assert.Contains("no program", text, StringComparison.Ordinal);
        }
        else
        {
            Assert.Matches($@"^An error occurred invoking '{tool}': '{tool}' has no option '{guess}' \(nearest: {nearest}\); it takes [a-zA-Z, ]+$", text);
        }
    }

    // Every required option, against a program that does not exist: past the check, a call fails on that.
    private static Dictionary<string, object?> RealArguments(string tool) => tool switch
    {
        "function" => new() { ["programId"] = "no_such_program", ["address"] = "f" },
        "comment" => new() { ["programId"] = "no_such_program", ["address"] = "0x1000", ["text"] = "c" },
        "xrefs" => new() { ["programId"] = "no_such_program", ["address"] = "0x1000" },
        _ => throw new ArgumentOutOfRangeException(nameof(tool), tool, null),
    };

    private static string Text(CallToolResult reply) => Assert.IsType<TextContentBlock>(reply.Content[0]).Text;

    private static async Task<IList<McpClientTool>> ToolsAsync(params string[] flags)
    {
        await using var client = await StartAsync(flags);
        return await client.ListToolsAsync(cancellationToken: Ct);
    }

    private static async Task<McpClient> StartAsync(params string[] flags)
    {
        var dll = TestEngine.McpServer();

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = SuiteTemp.McpServerArguments(dll, ["--data-dir", Directory.CreateTempSubdirectory("ghs_tools_").FullName, .. flags]),
        });
        return await McpClient.CreateAsync(transport, cancellationToken: Ct);
    }

    private static JsonElement Properties(McpClientTool tool) => tool.JsonSchema.GetProperty("properties");

    private static IEnumerable<string> Descriptions(McpClientTool tool) =>
        Properties(tool).EnumerateObject()
            .Select(p => p.Value.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "")
            .Prepend(tool.Description);

    private static List<string?> Values(IList<McpClientTool> tools, string tool, string parameter) =>
        [.. Properties(tools.Single(t => t.Name == tool))
            .GetProperty(parameter)
            .GetProperty("enum")
            .EnumerateArray()
            .Select(v => v.GetString())];
}
