package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.cparser.C.CParser;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeDependencyException;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.StandAloneDataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Program;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DefineStructResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DefinedType;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.StructFieldSpec;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * A struct stated field by field, or the types C source declares, made in a program's data types. Every type is built
 * and compared with what stands under its name before one is written, so a refusal leaves the program as it was.
 */
final class StructDefiner {

    static final String CREATED = "created";
    static final String UNCHANGED = "unchanged";
    static final String REPLACED = "replaced";
    static final String DIFFERS = "differs";

    private StructDefiner() {
    }

    /** What the definition asks for, before anything is written: the types to make, or why none can be. */
    private record Built(List<DataType> types, String refusal, String reason) {

        static Built refused(String refusal, String reason) {
            return new Built(List.of(), refusal, reason);
        }
    }

    /**
     * Inside the caller's transaction. {@code typeNamed} is the engine's reading of a type as set_type reads one, null
     * where the program knows no such type.
     */
    static DefineStructResult define(
            Program program, String name, List<StructFieldSpec> fields, int size, String cSource, List<String> keepStanding,
            boolean replace, boolean checkOnly, Function<String, DataType> typeNamed) {
        DataTypeManager types = program.getDataTypeManager();
        boolean fromSource = cSource != null && !cSource.isBlank();
        if (fromSource && ((name != null && !name.isBlank()) || !fields.isEmpty() || size != 0)) {
            return DefineStructResult.failure("a struct is stated by name and fields or by c_source, not by both");
        }
        if (!fromSource) {
            Built built = fromFields(types, name == null ? "" : name.trim(), fields, size, typeNamed);
            return built.refusal().isEmpty() ? place(types, built.types(), replace, checkOnly) : refused(built);
        }
        // The parser stores what it reads, so it reads into a manager of its own and the program is asked only for the
        // types the source names without declaring.
        StandAloneDataTypeManager scratch = new StandAloneDataTypeManager("define_struct", types.getDataOrganization());
        int tx = scratch.startTransaction("parse");
        try {
            Built built = fromSource(scratch, types, cSource, keepStanding);
            return built.refusal().isEmpty() ? place(types, built.types(), replace, checkOnly) : refused(built);
        } finally {
            scratch.endTransaction(tx, true);
            scratch.close();
        }
    }

    private static DefineStructResult refused(Built built) {
        return new DefineStructResult(true, "", built.refusal(), built.reason(), List.of());
    }

    private static Built fromFields(
            DataTypeManager types, String name, List<StructFieldSpec> fields, int size, Function<String, DataType> typeNamed) {
        // Past Ghidra's own rule: a name with a space, a path separator or a pointer or array mark is one no type
        // spelling can name afterwards.
        if (name.isEmpty() || !DataUtilities.isValidDataTypeName(name)
                || name.chars().anyMatch(c -> Character.isWhitespace(c) || "/*[]".indexOf(c) >= 0)) {
            return Built.refused("name_refused", "'" + name + "' cannot name a data type");
        }
        if (size < 0) {
            return Built.refused("bad_size", "size is " + size);
        }
        record Placed(StructFieldSpec field, DataType type) {
            long end() {
                return field.offset() + type.getLength();
            }
        }
        List<Placed> placed = new ArrayList<>();
        for (StructFieldSpec field : fields) {
            DataType type = field.type() == null || field.type().isBlank() ? null : typeNamed.apply(field.type().trim());
            if (type == null) {
                return Built.refused("unknown_type", "the field at " + field.offset() + " names the type '" + field.type()
                        + "', which the program does not have; define it first with define_struct, or name one data_type finds");
            }
            if (type.getLength() <= 0) {
                return Built.refused("unsized_type", "the field at " + field.offset() + " is a " + type.getDisplayName()
                        + ", which has no size of its own");
            }
            if (field.offset() < 0 || field.offset() > Integer.MAX_VALUE - type.getLength()) {
                return Built.refused("bad_offset", "a field is stated at " + field.offset());
            }
            placed.add(new Placed(field, type));
        }
        placed.sort(Comparator.comparingLong(p -> p.field().offset()));
        for (int i = 1; i < placed.size(); i++) {
            Placed before = placed.get(i - 1);
            Placed at = placed.get(i);
            if (at.field().offset() < before.end()) {
                return Built.refused("fields_overlap", "the field at " + at.field().offset() + " starts inside the field at "
                        + before.field().offset() + ", which is " + before.type().getLength() + " bytes");
            }
        }
        long end = placed.isEmpty() ? 0 : placed.get(placed.size() - 1).end();
        if (size != 0 && end > size) {
            return Built.refused("past_size", "the fields end at " + end + " and size is " + size);
        }
        if (size == 0 && end == 0) {
            return Built.refused("empty", "no field and no size is stated");
        }
        // Not packed: each field stands where the caller stated it, and the bytes between fields stay undefined.
        StructureDataType struct = new StructureDataType(CategoryPath.ROOT, name, size != 0 ? size : (int) end, types);
        for (Placed at : placed) {
            String fieldName = at.field().name() == null || at.field().name().isBlank() ? null : at.field().name().trim();
            try {
                struct.replaceAtOffset((int) at.field().offset(), at.type(), at.type().getLength(), fieldName, null);
            } catch (IllegalArgumentException e) {
                return Built.refused("bad_field", "the field at " + at.field().offset() + ": " + e.getMessage());
            }
        }
        return new Built(List.of(struct), "", "");
    }

    private static Built fromSource(DataTypeManager scratch, DataTypeManager types, String cSource, List<String> keepStanding) {
        CParser parser = new CParser(scratch, true, new DataTypeManager[] {types});
        try {
            parser.parse(cSource);
        } catch (Exception | Error e) {
            // The parser's lexer reports a character it cannot read as an Error.
            String said = parser.getParseMessages();
            return Built.refused("parse_failed", said == null || said.isBlank() ? String.valueOf(e.getMessage()) : said.trim());
        }
        if (!parser.didParseSucceed()) {
            return Built.refused("parse_failed", String.valueOf(parser.getParseMessages()).trim());
        }
        Set<String> undefinedTags = new TreeSet<>();
        Built unresolved = programsOwnTags(scratch, types, undefinedTags);
        if (unresolved != null) {
            return unresolved;
        }
        // What the source declared, by the path each stands at: a struct and the typedef of it are two types.
        Set<String> declared = new TreeSet<>();
        for (Map<String, DataType> group : List.of(parser.getComposites(), parser.getEnums(), parser.getTypes())) {
            for (DataType type : group.values()) {
                // A type the source only names is the program's own, and is not this definition's to compare or replace.
                if (type != null && !type.isDeleted() && type.getDataTypeManager() == scratch) {
                    declared.add(type.getPathName());
                }
            }
        }
        for (String path : declared) {
            Built unsized = placeholderHeld(scratch.getDataType(path), undefinedTags);
            if (unsized != null) {
                return unsized;
            }
        }
        if (declared.isEmpty()) {
            return Built.refused("nothing_defined", "the source declares no struct, union, enum or typedef, and one written "
                    + "with no member or constant only names a type");
        }
        // A kept type takes the layout it stands with before anything is compared, and what the source declared around
        // it is laid out again around that.
        for (String path : keepStanding) {
            DataType standing = declared.contains(path) ? types.getDataType(path) : null;
            if (standing != null) {
                scratch.resolve(standing, DataTypeConflictHandler.REPLACE_HANDLER);
            }
        }
        List<DataType> built = new ArrayList<>();
        for (String path : declared) {
            DataType type = scratch.getDataType(path);
            if (type != null) {
                built.add(type);
            }
        }
        return new Built(built, "", "");
    }

    // The parser reads a struct, union or enum the source names by its tag (struct A, struct A *, enum E) and never
    // defines as one of its own with no member or constant, which would be compared with the program's A, refused as
    // differing, and on a replace would empty it. Where the program has a type of that kind and name, it stands in for
    // the placeholder, and what the source declared holds it instead; where it has none, a struct or union stands as C's
    // incomplete type, its path in undefinedTags. A placeholder is told by what the parser made, not by the source's text,
    // which comments and strings defeat: C has no struct or union without a member and no enum without a constant, and an
    // empty body, which Ghidra's grammar takes for a struct or union but not for an enum, states no layout either.
    private static Built programsOwnTags(DataTypeManager scratch, DataTypeManager types, Set<String> undefinedTags) {
        List<DataType> placeholders = new ArrayList<>();
        scratch.getAllDataTypes().forEachRemaining(type -> {
            if ((type instanceof Composite composite && composite.getNumComponents() == 0)
                    || (type instanceof Enum constants && constants.getCount() == 0)) {
                placeholders.add(type);
            }
        });
        for (DataType placeholder : placeholders) {
            DataType standing = types.getDataType(placeholder.getCategoryPath(), placeholder.getName());
            if (standing == null) {
                if (placeholder instanceof Composite) {
                    undefinedTags.add(placeholder.getPathName());
                }
                continue;
            }
            boolean sameKind = placeholder instanceof Enum
                    ? standing instanceof Enum
                    : standing instanceof Composite && (standing instanceof Structure) == (placeholder instanceof Structure);
            if (!sameKind) {
                return Built.refused("unknown_type", "the source names " + tagOf(placeholder) + " " + placeholder.getName()
                        + ", and the program's " + placeholder.getName() + " is a " + GhidraLibraryEngine.kindOf(standing)
                        + "; name it without the tag, or define it in the source");
            }
            try {
                scratch.replaceDataType(placeholder, standing, true);
            } catch (DataTypeDependencyException e) {
                return Built.refused("parse_failed", "the program's " + placeholder.getName() + " cannot stand in for "
                        + tagOf(placeholder) + " " + placeholder.getName() + ": " + e.getMessage());
            }
        }
        return null;
    }

    // A declared type holding, by value and not through a pointer, a struct or union no one defines has no layout.
    private static Built placeholderHeld(DataType type, Set<String> undefinedTags) {
        if (!(type instanceof Composite composite) || undefinedTags.contains(type.getPathName())) {
            return null;
        }
        for (DataTypeComponent component : composite.getComponents()) {
            DataType held = component.getDataType();
            while (held instanceof TypeDef alias) {
                held = alias.getDataType();
            }
            if (held instanceof Composite inner && undefinedTags.contains(inner.getPathName())) {
                String field = component.getFieldName() == null ? component.getDefaultFieldName() : component.getFieldName();
                return Built.refused("unsized_type", "the field " + field + " of " + type.getName() + " is " + tagOf(inner) + " "
                        + inner.getName() + ", which neither the source nor the program defines; define it in the source, or "
                        + "first with define_struct");
            }
        }
        return null;
    }

    private static String tagOf(DataType type) {
        return type instanceof Enum ? "enum" : type instanceof Structure ? "struct" : "union";
    }

    private static final int MOST_PARTS = 64;

    /** A type's layout in words, for the record of what a replace took. */
    static String layoutOf(DataType type) {
        List<String> parts = new ArrayList<>();
        if (type instanceof Composite composite) {
            DataTypeComponent[] components =
                    composite instanceof Structure struct ? struct.getDefinedComponents() : composite.getComponents();
            for (DataTypeComponent component : components) {
                String name = component.getFieldName() == null ? component.getDefaultFieldName() : component.getFieldName();
                parts.add(component.getOffset() + " " + component.getDataType().getDisplayName() + " " + name);
            }
        } else if (type instanceof Enum constants) {
            for (String name : constants.getNames()) {
                parts.add(name + "=" + constants.getValue(name));
            }
        } else if (type instanceof TypeDef alias) {
            parts.add("of " + alias.getDataType().getDisplayName());
        }
        String more = parts.size() > MOST_PARTS ? " and " + (parts.size() - MOST_PARTS) + " more" : "";
        return GhidraLibraryEngine.kindOf(type) + " of " + type.getLength() + " bytes"
                + (parts.isEmpty() ? "" : ": " + String.join(", ", parts.subList(0, Math.min(parts.size(), MOST_PARTS))) + more);
    }

    // A struct that holds a type by value, and not packed, keeps each field where it stands: a type grown past the bytes
    // the field has, the next field's or the struct's end, stays cut to them (Ghidra's StructureDB.dataTypeSizeChanged),
    // a layout no definition states, so neither the program nor a replay of the journal could read the holder again. Which
    // holders that leaves is answered by Ghidra's own resize, run on copies of them in a manager of their own: the program's
    // holders are found from each replaced type through what holds it by value, and the stated types are given to the
    // copies with the handler the write uses. Null where every holder has room.
    private static String holdersWithNoRoom(DataTypeManager types, List<DataType> wanted) {
        Map<String, DataType> holders = new LinkedHashMap<>();
        Deque<DataType> walk = new ArrayDeque<>();
        for (DataType type : wanted) {
            DataType standing = types.getDataType(type.getCategoryPath(), type.getName());
            if (standing != null && !standing.isEquivalent(type)) {
                walk.add(standing);
            }
        }
        Set<String> seen = new HashSet<>();
        while (!walk.isEmpty()) {
            DataType held = walk.pop();
            if (!seen.add(held.getPathName())) {
                continue;
            }
            // A pointer's size does not follow what it points at; a typedef's and an array's do, and a holder's may.
            for (DataType parent : held.getParents()) {
                if (parent instanceof Composite) {
                    holders.putIfAbsent(parent.getPathName(), parent);
                    walk.add(parent);
                } else if (parent instanceof TypeDef || parent instanceof Array) {
                    walk.add(parent);
                }
            }
        }
        if (holders.isEmpty()) {
            return null;
        }
        StandAloneDataTypeManager trial = new StandAloneDataTypeManager("define_struct room", types.getDataOrganization());
        int tx = trial.startTransaction("room");
        try {
            for (DataType holder : holders.values()) {
                trial.resolve(holder, DataTypeConflictHandler.DEFAULT_HANDLER);
            }
            for (DataType type : wanted) {
                trial.resolve(type, DataTypeConflictHandler.REPLACE_HANDLER);
            }
            List<String> cut = new ArrayList<>();
            for (DataType holder : holders.values()) {
                if (!(trial.getDataType(holder.getDataTypePath()) instanceof Structure copy)) {
                    continue;
                }
                for (DataTypeComponent component : copy.getDefinedComponents()) {
                    int needed = component.getDataType().getLength();
                    if (!component.isBitFieldComponent() && needed > component.getLength()) {
                        String field = component.getFieldName() == null ? component.getDefaultFieldName() : component.getFieldName();
                        cut.add(holder.getName() + " holds " + component.getDataType().getDisplayName() + " " + field + " at "
                                + component.getOffset() + " in " + component.getLength() + " bytes, and it would be " + needed);
                    }
                }
            }
            return cut.isEmpty() ? null : String.join("; ", cut);
        } finally {
            trial.endTransaction(tx, true);
            trial.close();
        }
    }

    private static DefineStructResult place(DataTypeManager types, List<DataType> wanted, boolean replace, boolean checkOnly) {
        List<String> outcomes = new ArrayList<>();
        List<String> stood = new ArrayList<>();
        List<String> differing = new ArrayList<>();
        for (DataType type : wanted) {
            DataType standing = types.getDataType(type.getCategoryPath(), type.getName());
            if (standing == null) {
                outcomes.add(CREATED);
                stood.add("");
            } else if (standing.isEquivalent(type)) {
                outcomes.add(UNCHANGED);
                stood.add("");
            } else {
                outcomes.add(replace ? REPLACED : DIFFERS);
                // Read before the write below: replacing gives the standing type the stated layout.
                stood.add(layoutOf(standing));
                differing.add(type.getName() + " (" + standing.getLength() + " bytes as it stands, " + type.getLength() + " as stated)");
            }
        }
        boolean refused = !replace && !differing.isEmpty();
        if (replace && !differing.isEmpty()) {
            String noRoom = holdersWithNoRoom(types, wanted);
            if (noRoom != null) {
                return refused(Built.refused("no_room", "a struct that holds a replaced type has no room for its stated layout: "
                        + noRoom + "; state the holder again with room first, or the holder and the type together in one cSource"));
            }
        }
        List<DefinedType> rows = new ArrayList<>();
        for (int i = 0; i < wanted.size(); i++) {
            DataType type = wanted.get(i);
            String outcome = outcomes.get(i);
            boolean write = !refused && !checkOnly && !UNCHANGED.equals(outcome);
            // Replacing keeps the type that stands and gives it the stated layout, so data already of that type follows.
            // The same handler for a type made new: one that holds a replaced type would otherwise bring the stated layout
            // in beside the standing one, under a name of Ghidra's choosing.
            DataType now = write
                    ? types.resolve(type, replace ? DataTypeConflictHandler.REPLACE_HANDLER : DataTypeConflictHandler.DEFAULT_HANDLER)
                    : type;
            rows.add(new DefinedType(
                    now.getName(), now.getPathName(), GhidraLibraryEngine.kindOf(now), now.getLength(), outcome, stood.get(i)));
        }
        return refused
                ? new DefineStructResult(true, "", DIFFERS, "a type of that name stands with another layout: " + String.join(", ", differing)
                        + "; replace gives it the stated one", rows)
                : new DefineStructResult(true, "", "", "", rows);
    }
}
