package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.cparser.C.CParser;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BitFieldDataType;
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
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DefineStructResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DefinedType;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.StructFieldSpec;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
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
    static final String COMPLETED = "completed";

    // What an empty type made for a tag named before its definition says of itself, in the program and to a reader of it
    // in Ghidra: only such a type is completed by a later definition without replace, and an empty one the program had
    // otherwise, from an import or a script, is not this call's to fill in.
    static final String INCOMPLETE = "C's incomplete type: named before any definition, which define_struct completes";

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
            return built.refusal().isEmpty() ? place(program, built.types(), replace, checkOnly) : refused(built);
        }
        // The parser stores what it reads, so it reads into a manager of its own and the program is asked only for the
        // types the source names without declaring.
        StandAloneDataTypeManager scratch = new StandAloneDataTypeManager("define_struct", types.getDataOrganization());
        int tx = scratch.startTransaction("parse");
        try {
            Built built = fromSource(scratch, types, cSource, keepStanding);
            return built.refusal().isEmpty() ? place(program, built.types(), replace, checkOnly) : refused(built);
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
    // the placeholder, and what the source declared holds it instead; where it has none, the tag stands as C's incomplete
    // type, its path in undefinedTags and its description INCOMPLETE. A placeholder is told by what the parser made, not
    // by the source's text, which comments and strings defeat: C has no struct or union without a member and no enum
    // without a constant, and an empty body, which Ghidra's grammar takes for a struct or union but not for an enum,
    // states no layout either.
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
                undefinedTags.add(placeholder.getPathName());
                placeholder.setDescription(INCOMPLETE);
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

    // A declared type holding, by value and not through a pointer, a tag no one defines has no layout: an incomplete
    // struct or union has no members to lay out, and an enum's size is its definition's, where the parser's empty one
    // would take a default. A typedef names a struct or union no one defines as C does, its incomplete type, but not an
    // array of one, which has no length, nor such an enum, which has no size.
    private static Built placeholderHeld(DataType type, Set<String> undefinedTags) {
        if (type == null || undefinedTags.contains(type.getPathName())) {
            return null;
        }
        if (type instanceof TypeDef alias) {
            DataType held = alias.getDataType();
            boolean inArray = false;
            while (held instanceof TypeDef || held instanceof Array) {
                inArray |= held instanceof Array;
                held = held instanceof TypeDef inner ? inner.getDataType() : ((Array) held).getDataType();
            }
            if ((inArray || held instanceof Enum) && (held instanceof Composite || held instanceof Enum)
                    && undefinedTags.contains(held.getPathName())) {
                return Built.refused("unsized_type", "the typedef " + type.getName() + " names " + (inArray ? "an array of " : "")
                        + tagOf(held) + " " + held.getName() + ", which neither the source nor the program defines; define it in "
                        + "the source, or first with define_struct");
            }
            return null;
        }
        if (!(type instanceof Composite composite)) {
            return null;
        }
        for (DataTypeComponent component : composite.getComponents()) {
            DataType held = component.getDataType();
            while (held instanceof TypeDef || held instanceof Array) {
                held = held instanceof TypeDef alias ? alias.getDataType() : ((Array) held).getDataType();
            }
            if ((held instanceof Composite || held instanceof Enum) && undefinedTags.contains(held.getPathName())) {
                String field = component.getFieldName() == null ? component.getDefaultFieldName() : component.getFieldName();
                return Built.refused("unsized_type", "the field " + field + " of " + type.getName() + " is " + tagOf(held) + " "
                        + held.getName() + ", which neither the source nor the program defines; define it in the source, or "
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
        List<String> parts = partsOf(type);
        String more = parts.size() > MOST_PARTS ? " and " + (parts.size() - MOST_PARTS) + " more" : "";
        return GhidraLibraryEngine.kindOf(type) + " of " + type.getLength() + " bytes"
                + (parts.isEmpty() ? "" : ": " + String.join(", ", parts.subList(0, Math.min(parts.size(), MOST_PARTS))) + more);
    }

    // A struct's or union's fields as offset, type and name, an enum's constants as name=value, or what a typedef names.
    private static List<String> partsOf(DataType type) {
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
        return parts;
    }

    // What a type standing under a name and the one stated for it differ in, in words: the kind, then the size and the
    // packing, then the first field, constant or named type that is not the same. A differs refusal that named sizes
    // alone said nothing where the sizes were equal, as of two enums whose constants differ.
    static String differenceOf(DataType standing, DataType stated) {
        String kind = GhidraLibraryEngine.kindOf(standing);
        if (!kind.equals(GhidraLibraryEngine.kindOf(stated))) {
            return "a " + kind + " as it stands, a " + GhidraLibraryEngine.kindOf(stated) + " as stated";
        }
        List<String> said = new ArrayList<>();
        if (standing.getLength() != stated.getLength()) {
            said.add(standing.getLength() + " bytes as it stands, " + stated.getLength() + " as stated");
        }
        List<String> was = partsOf(standing);
        List<String> is = partsOf(stated);
        // An empty type's packing and alignment lay out nothing.
        if (standing instanceof Composite wasLaid && stated instanceof Composite isLaid && !was.isEmpty()) {
            if (wasLaid.isPackingEnabled() != isLaid.isPackingEnabled()) {
                said.add((wasLaid.isPackingEnabled() ? "packed" : "not packed") + " as it stands, "
                        + (isLaid.isPackingEnabled() ? "packed" : "not packed") + " as stated");
            } else if (wasLaid.getAlignment() != isLaid.getAlignment()) {
                said.add("alignment " + wasLaid.getAlignment() + " as it stands, " + isLaid.getAlignment() + " as stated");
            }
        }
        int first = 0;
        while (first < was.size() && first < is.size() && was.get(first).equals(is.get(first))) {
            first++;
        }
        if (standing instanceof TypeDef) {
            if (first == 0) {
                said.add(was.get(0) + " as it stands, " + is.get(0) + " as stated");
            }
        } else if (first < was.size() || first < is.size()) {
            String part = standing instanceof Enum ? "constant" : "field";
            String asItStands = first < was.size() ? part + " " + was.get(first) : "no " + part + (first == 0 ? "" : " after " + was.get(first - 1));
            String asStated = first < is.size() ? part + " " + is.get(first) : "no " + part + (first == 0 ? "" : " after " + is.get(first - 1));
            said.add(asItStands + " as it stands, " + asStated + " as stated");
        }
        return said.isEmpty() ? "another layout in what these words do not name; stood gives the one that stands" : String.join("; ", said);
    }

    // An empty struct, union or enum this tool made for a tag named before its definition, and a definition of it of the
    // same kind: C completes an incomplete type where it is defined, so the definition is no replace of a layout.
    private static boolean completes(DataType standing, DataType stated) {
        boolean empty = (standing instanceof Composite composite && composite.getNumComponents() == 0)
                || (standing instanceof Enum constants && constants.getCount() == 0);
        boolean sameKind = (standing instanceof Structure && stated instanceof Structure)
                || (standing instanceof Union && stated instanceof Union)
                || (standing instanceof Enum && stated instanceof Enum);
        return empty && sameKind && INCOMPLETE.equals(standing.getDescription());
    }

    private static final int MOST_DATA = 8;

    // Defined data of the type by value, directly or through typedefs and arrays: a completion lays it out again, which a
    // replace is asked for. The first few, and whether there are more; data of a struct that holds the type is that
    // struct's, a holder. The listing is walked whole only where no data of the type stands, as Ghidra's own write walks it.
    private static List<String> dataOf(Program program, DataType type) {
        List<String> found = new ArrayList<>();
        for (Data data : program.getListing().getDefinedData(true)) {
            DataType held = data.getDataType();
            while (held instanceof TypeDef || held instanceof Array) {
                held = held instanceof TypeDef alias ? alias.getDataType() : ((Array) held).getDataType();
            }
            if (held.getDataTypePath().equals(type.getDataTypePath())) {
                if (found.size() == MOST_DATA) {
                    found.add("more");
                    break;
                }
                found.add(data.getDataType().getDisplayName() + " at " + data.getAddress());
            }
        }
        return found;
    }

    /** A field of a struct or union that holds a type by value. */
    private record Holding(Composite holder, DataTypeComponent component) {

        String words() {
            String field = component.getFieldName() == null ? component.getDefaultFieldName() : component.getFieldName();
            return holder.getName() + " holds " + component.getDataType().getDisplayName() + " as " + field + " at "
                    + component.getOffset();
        }
    }

    // A replace leaves Ghidra to lay out again by itself each struct or union that holds the type by value: an unpacked
    // one grows the field or cuts it, at its next field or at a size it was stated with, and a packed one moves what
    // follows. That layout is no line's, so no replay of the journal makes the holder again. Which holders a change
    // reaches is told by what their layout is made of, never by computing it: any holder's takes the type's length, and a
    // packed one's its alignment too, while an unpacked one's alignment is its own (CompositeAlignmentHelper). Each holder
    // the change reaches has to be stated by the same call, which then judges it as one of its own types. Null where
    // the call states them all.
    private static String holdersNotStated(DataTypeManager types, List<DataType> wanted) {
        Set<String> stated = new HashSet<>();
        for (DataType type : wanted) {
            stated.add(type.getPathName());
        }
        List<String> said = new ArrayList<>();
        for (DataType type : wanted) {
            DataType standing = types.getDataType(type.getCategoryPath(), type.getName());
            if (standing == null || standing.isEquivalent(type)) {
                continue;
            }
            // An empty struct or union is held as a field of no length, whatever length Ghidra gives the type itself.
            boolean length = standing.isZeroLength() || standing.getLength() != type.getLength();
            boolean alignment = standing.getAlignment() != type.getAlignment();
            List<Holding> left = holdersOf(standing, length, alignment).stream()
                    .filter(holding -> !stated.contains(holding.holder().getPathName()))
                    .toList();
            if (left.isEmpty()) {
                continue;
            }
            String change = standing.isZeroLength()
                    ? "is completed from no length to " + type.getLength() + " bytes"
                    : length
                    ? "goes from " + standing.getLength() + " bytes to " + type.getLength()
                    : "keeps its " + type.getLength() + " bytes and goes from alignment " + standing.getAlignment() + " to "
                            + type.getAlignment();
            said.add(type.getName() + " " + change + ", and " + words(left) + inTurn(left, stated));
        }
        return said.isEmpty() ? null : String.join("; ", said);
    }

    // The fields that hold a type by value, directly or through typedefs and arrays and never through a pointer, whose
    // holder's layout the change reaches. An array of no elements has no length for the type's to change.
    private static List<Holding> holdersOf(DataType type, boolean length, boolean alignment) {
        record Step(DataType held, boolean length) {
        }
        List<Holding> found = new ArrayList<>();
        Deque<Step> walk = new ArrayDeque<>(List.of(new Step(type, length)));
        Set<String> seen = new HashSet<>();
        while (!walk.isEmpty()) {
            Step step = walk.pop();
            if (!seen.add(step.held().getPathName())) {
                continue;
            }
            for (DataType parent : step.held().getParents()) {
                if (parent instanceof Composite holder) {
                    if (!step.length() && !(alignment && holder.isPackingEnabled())) {
                        continue;
                    }
                    for (DataTypeComponent component : holder.getDefinedComponents()) {
                        DataType held = component.getDataType();
                        held = held instanceof BitFieldDataType bits ? bits.getBaseDataType() : held;
                        if (held.getDataTypePath().equals(step.held().getDataTypePath())) {
                            found.add(new Holding(holder, component));
                        }
                    }
                } else if (parent instanceof TypeDef) {
                    walk.add(new Step(parent, step.length()));
                } else if (parent instanceof Array array) {
                    walk.add(new Step(parent, step.length() && array.getNumElements() > 0));
                }
            }
        }
        return found;
    }

    // The structs, unions, enums and typedefs data of a type is made of by value, by path: the type itself, and what it
    // reaches through typedefs, arrays and members, never through a pointer. The walk holdersOf makes, the other way.
    static List<String> madeOf(DataType type) {
        Set<String> found = new TreeSet<>();
        Deque<DataType> walk = new ArrayDeque<>(List.of(type));
        while (!walk.isEmpty()) {
            DataType held = walk.pop();
            if (held instanceof Array array) {
                walk.add(array.getDataType());
            } else if (held instanceof BitFieldDataType bits) {
                walk.add(bits.getBaseDataType());
            } else if ((held instanceof TypeDef || held instanceof Composite || held instanceof Enum) && found.add(held.getPathName())) {
                if (held instanceof TypeDef alias) {
                    walk.add(alias.getDataType());
                } else if (held instanceof Composite composite) {
                    for (DataTypeComponent component : composite.getDefinedComponents()) {
                        walk.add(component.getDataType());
                    }
                }
            }
        }
        return List.copyOf(found);
    }

    // A holder left out changes with the type, and what holds it in turn changes with it where its own length does: named
    // too, so that one refusal names every type the way round may have to state.
    private static String inTurn(List<Holding> left, Set<String> stated) {
        List<Holding> further = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Deque<Composite> walk = new ArrayDeque<>();
        left.forEach(holding -> walk.add(holding.holder()));
        while (!walk.isEmpty()) {
            Composite holder = walk.pop();
            if (!seen.add(holder.getPathName())) {
                continue;
            }
            for (Holding holding : holdersOf(holder, true, true)) {
                if (!stated.contains(holding.holder().getPathName())) {
                    further.add(holding);
                    walk.add(holding.holder());
                }
            }
        }
        return further.isEmpty() ? "" : ", and in turn " + words(further);
    }

    private static String words(List<Holding> holdings) {
        List<String> words = new ArrayList<>();
        holdings.forEach(holding -> words.add(holding.words()));
        return String.join(", ", words);
    }

    private static DefineStructResult place(Program program, List<DataType> wanted, boolean replace, boolean checkOnly) {
        DataTypeManager types = program.getDataTypeManager();
        List<String> outcomes = new ArrayList<>();
        List<String> stood = new ArrayList<>();
        List<String> differing = new ArrayList<>();
        boolean completing = false;
        for (DataType type : wanted) {
            DataType standing = types.getDataType(type.getCategoryPath(), type.getName());
            List<String> data = standing != null && !replace && completes(standing, type) ? dataOf(program, standing) : List.of();
            if (standing == null) {
                outcomes.add(CREATED);
                stood.add("");
            } else if (standing.isEquivalent(type)) {
                outcomes.add(UNCHANGED);
                stood.add("");
            } else if (completes(standing, type) && data.isEmpty()) {
                // Nothing is laid out by the empty type, so filling it in takes nothing a replace would.
                outcomes.add(COMPLETED);
                stood.add("");
                completing = true;
            } else {
                outcomes.add(replace ? REPLACED : DIFFERS);
                // Read before the write below: replacing gives the standing type the stated layout.
                stood.add(layoutOf(standing));
                differing.add(type.getName() + " (" + differenceOf(standing, type) + (data.isEmpty() ? "" : "; it is C's "
                        + "incomplete type, and data is of it, " + String.join(", ", data) + ", which completing it lays out "
                        + "again") + ")");
            }
        }
        boolean refused = !replace && !differing.isEmpty();
        // A completion changes the length a holder holds the type with, as a replace does, so it is held to the same rule.
        if (!refused && (completing || !differing.isEmpty())) {
            String left = holdersNotStated(types, wanted);
            if (left != null) {
                return refused(Built.refused("holder_not_stated", "a replace, or a completion of C's incomplete type, changes "
                        + "each struct or union that holds the type by value, and this call does not state them: " + left
                        + ". Ghidra would lay each out again by itself, a layout no line states and no replay makes; state the "
                        + "type and every holder named together in one cSource, with replace"));
            }
        }
        List<DefinedType> rows = new ArrayList<>();
        for (int i = 0; i < wanted.size(); i++) {
            DataType type = wanted.get(i);
            String outcome = outcomes.get(i);
            boolean write = !refused && !checkOnly && !UNCHANGED.equals(outcome);
            // Replacing keeps the type that stands and gives it the stated layout, so data already of that type follows.
            // The same handler for a type made new: one that holds a replaced type would otherwise bring the stated layout
            // in beside the standing one, under a name of Ghidra's choosing. A completion keeps the empty type the same way.
            DataType now = write
                    ? types.resolve(type, replace || completing ? DataTypeConflictHandler.REPLACE_HANDLER : DataTypeConflictHandler.DEFAULT_HANDLER)
                    : type;
            if (write && COMPLETED.equals(outcome) && INCOMPLETE.equals(now.getDescription())) {
                now.setDescription("");
            }
            rows.add(new DefinedType(
                    now.getName(), now.getPathName(), GhidraLibraryEngine.kindOf(now), now.getLength(), outcome, stood.get(i)));
        }
        return refused
                ? new DefineStructResult(true, "", DIFFERS, "a type of that name stands with another layout: " + String.join("; ", differing)
                        + "; replace gives it the stated one", rows)
                : new DefineStructResult(true, "", "", "", rows);
    }
}
