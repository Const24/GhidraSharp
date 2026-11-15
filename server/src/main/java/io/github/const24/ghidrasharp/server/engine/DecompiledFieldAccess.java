package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FieldAccessFilter;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FieldAccessRow;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The memory a decompiled function reads and writes, each access by the value its address is made from (D150, D151). */
final class DecompiledFieldAccess {

    static final String READ = "read";
    static final String WRITE = "write";
    static final String ADDRESS = "address";

    private static final int FOLLOW_DEPTH = 64;
    // How many loads deep a base is printed: *(*(*(ECX+0x4)+0x8)+0xc) and no further.
    private static final int BASE_DEPTH = 3;

    /** A value as another value plus a constant, and what was passed on the way from one to the other. */
    private record Origin(Varnode root, long delta, boolean indexed, boolean mayHaveChanged) {
        Origin plus(long more) {
            return new Origin(root, delta + more, indexed, mayHaveChanged);
        }

        Origin marked(boolean index, boolean changed) {
            return new Origin(root, delta, indexed || index, mayHaveChanged || changed);
        }

        boolean sameValueAs(Origin other) {
            return root == other.root && delta == other.delta && indexed == other.indexed;
        }
    }

    private record Kept(Address at, FieldAccessRow row) {
    }

    private final Program program;
    private final Function function;
    private final FieldAccessFilter filter;
    private final Register stackPointer;
    private final Register filterRegister;
    private final String filterText;
    private final long pointerMask;
    private final boolean asked;
    // Without it a function's joins are walked once per path to them, which on real code did not end (D150).
    private final IdentityHashMap<Varnode, Origin> known = new IdentityHashMap<>();
    private final Map<String, Kept> rows = new LinkedHashMap<>();

    private DecompiledFieldAccess(Program program, Function function, FieldAccessFilter filter) {
        this.program = program;
        this.function = function;
        this.filter = filter;
        this.stackPointer = program.getCompilerSpec().getStackPointer();
        String base = filter.base() == null ? "" : filter.base().replaceAll("\\s", "");
        this.filterRegister = base.isEmpty() ? null : program.getRegister(base);
        this.filterText = base;
        this.asked = !base.isEmpty() || filter.fieldOffset() != null;
        int pointerSize = program.getDefaultPointerSize();
        this.pointerMask = pointerSize >= 8 ? -1L : (1L << (8 * pointerSize)) - 1;
    }

    /** Why the filter cannot be answered here, or null. */
    static String refusalOf(FieldAccessFilter filter) {
        String base = filter.base() == null ? "" : filter.base().replaceAll("\\s", "");
        if (base.regionMatches(true, 0, "0x", 0, 2)) {
            return "base " + filter.base() + " is a fixed address, and memory at a fixed address is no row here: the program "
                    + "records each read and write of one as a reference, which GetReferencesTo lists";
        }
        if (filter.fieldSize() < 0) {
            return "field_size is negative";
        }
        return null;
    }

    /** The function's accesses the filter keeps, by instruction, then offset. */
    static List<FieldAccessRow> accessesOf(HighFunction high, Program program, Function function, FieldAccessFilter filter) {
        DecompiledFieldAccess reader = new DecompiledFieldAccess(program, function, filter);
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(); ops.hasNext(); ) {
            reader.read(ops.next());
        }
        List<Kept> kept = new ArrayList<>(reader.rows.values());
        kept.sort(Comparator.comparing(Kept::at)
                .thenComparingLong(k -> k.row().offset())
                .thenComparing(k -> k.row().kind()));
        return kept.stream().map(Kept::row).toList();
    }

    private void read(PcodeOp op) {
        Address at = op.getSeqnum().getTarget();
        int opcode = op.getOpcode();
        switch (opcode) {
            case PcodeOp.LOAD -> through(at, READ, op.getInput(1), op.getOutput().getSize());
            case PcodeOp.STORE -> {
                through(at, WRITE, op.getInput(1), op.getInput(2).getSize());
                addressOf(at, op.getInput(2));
            }
            case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN -> {
                // Input 0 is where the call goes, or where the return does; what is passed or returned follows.
                for (int i = 1; i < op.getNumInputs(); i++) {
                    addressOf(at, op.getInput(i));
                }
            }
            default -> {
            }
        }
    }

    // A LOAD or STORE: memory at an address the code computes. Memory at an address fixed in the code is not one: the
    // decompiler holds it as a location, and names the operation that uses the value, not the instruction that read it (D151).
    private void through(Address at, String kind, Varnode address, int size) {
        Origin origin = originOf(address, 0);
        if (origin.root.isConstant() || origin.delta != 0 && isIndex(origin.root)) {
            return;
        }
        add(at, kind, baseOf(origin.root, 0), nameOf(origin.root), origin.delta, size, origin);
    }

    // The address of a field going into a call, into memory or out: only where a constant was added to a base, as the base
    // alone is passed wherever the whole object is, and a pointer to a local is no field of anything the function was given.
    // A count plus one is a value plus a constant too, so with nothing asked for only what the decompiler types as a
    // pointer is taken for an address; a caller that names a base or an offset has said where a field is.
    private void addressOf(Address at, Varnode value) {
        if (!asked && !isPointer(value)) {
            return;
        }
        Origin origin = originOf(value, 0);
        if (origin.delta == 0 || origin.root.isConstant() || isStackPointer(origin.root)) {
            return;
        }
        String base = baseOf(origin.root, 0);
        if (base.isEmpty()) {
            return;
        }
        add(at, ADDRESS, base, nameOf(origin.root), origin.delta, 0, origin);
    }

    private void add(Address at, String kind, String base, String variable, long offset, int size, Origin origin) {
        if (!keeps(base, variable, offset, size, origin.root)) {
            return;
        }
        boolean indexed = origin.indexed;
        boolean changed = origin.mayHaveChanged;
        String key = at + "|" + kind + "|" + base + "|" + variable + "|" + offset + "|" + size + "|" + indexed;
        FieldAccessRow row = new FieldAccessRow(at.toString(), function.getEntryPoint().toString(), function.getName(true),
                kind, base, variable, offset, size, indexed, changed);
        // Two operations of one instruction can reach one place by two routes: the sure one is kept.
        rows.merge(key, new Kept(at, row), (a, b) -> a.row().baseMayHaveChanged() ? b : a);
    }

    private boolean keeps(String base, String variable, long offset, int size, Varnode root) {
        if (filterRegister != null) {
            Register register = root.isInput() && root.isRegister() ? program.getRegister(root) : null;
            if (register == null || !register.getBaseRegister().equals(filterRegister.getBaseRegister())) {
                return false;
            }
        } else if (!filterText.isEmpty() && !filterText.equalsIgnoreCase(base) && !filterText.equals(variable)) {
            return false;
        }
        if (filter.fieldOffset() == null) {
            return true;
        }
        long wanted = filter.fieldOffset();
        return offset < wanted + Math.max(filter.fieldSize(), 1) && wanted < offset + Math.max(size, 1);
    }

    private Origin originOf(Varnode value, int depth) {
        Origin found = known.get(value);
        if (found == null) {
            // While a value is being followed it stands for itself, which is what a loop back to it finds.
            known.put(value, new Origin(value, 0, false, false));
            found = follow(value, depth);
            known.put(value, found);
        }
        // What was followed while its root was still being followed is finished from what the root came to.
        for (int i = 0; i < FOLLOW_DEPTH && found.root != value; i++) {
            Origin further = known.get(found.root);
            if (further == null || further.root == found.root) {
                break;
            }
            found = further.plus(found.delta).marked(found.indexed, found.mayHaveChanged);
        }
        return found;
    }

    private Origin follow(Varnode value, int depth) {
        Origin self = new Origin(value, 0, false, false);
        PcodeOp def = value.getDef();
        if (def == null || depth >= FOLLOW_DEPTH) {
            return self;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST -> {
                return originOf(def.getInput(0), depth + 1);
            }
            case PcodeOp.INDIRECT -> {
                // A value a call makes has a constant here in place of a value before it.
                Varnode before = def.getInput(0);
                return before.isConstant() ? self : originOf(before, depth + 1).marked(false, true);
            }
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                if (b.isConstant()) {
                    return originOf(a, depth + 1).plus(signed(b));
                }
                if (a.isConstant()) {
                    return originOf(b, depth + 1).plus(signed(a));
                }
                // base + index * size, written out: the side that is a product is the index.
                boolean aScaled = isScaled(a);
                boolean bScaled = isScaled(b);
                if (aScaled != bScaled) {
                    return originOf(aScaled ? b : a, depth + 1).marked(true, false);
                }
                return self;
            }
            case PcodeOp.INT_SUB -> {
                Varnode b = def.getInput(1);
                return b.isConstant() ? originOf(def.getInput(0), depth + 1).plus(-signed(b)) : self;
            }
            case PcodeOp.PTRADD -> {
                // base + index * size, the third input being the size.
                Varnode index = def.getInput(1);
                Varnode size = def.getInput(2);
                Origin base = originOf(def.getInput(0), depth + 1);
                return index.isConstant() && size.isConstant()
                        ? base.plus(signed(index) * signed(size))
                        : base.marked(true, false);
            }
            case PcodeOp.MULTIEQUAL -> {
                Origin agreed = null;
                boolean changed = false;
                for (Varnode input : def.getInputs()) {
                    Origin one = originOf(input, depth + 1);
                    if (one.root == value && one.delta == 0 && !one.indexed) {
                        continue;
                    }
                    if (agreed != null && !agreed.sameValueAs(one)) {
                        return self;
                    }
                    agreed = one;
                    changed |= one.mayHaveChanged;
                }
                return agreed == null ? self : agreed.marked(false, changed);
            }
            default -> {
                return self;
            }
        }
    }

    private static boolean isScaled(Varnode value) {
        PcodeOp def = value.getDef();
        for (int i = 0; def != null && i < 4; i++) {
            switch (def.getOpcode()) {
                case PcodeOp.INT_MULT, PcodeOp.INT_LEFT -> {
                    return true;
                }
                case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> def = def.getInput(0).getDef();
                default -> {
                    return false;
                }
            }
        }
        return false;
    }

    // A product, a shift or a value widened from a byte or two is a number and points nowhere, so a constant added to one is
    // where the memory is and the number its index: a table at a fixed address, which is no row as that memory is none.
    // A wider value widened is left alone, as a pointer kept in half a register is one.
    private boolean isIndex(Varnode root) {
        PcodeOp def = root.getDef();
        if (def == null) {
            return false;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.INT_MULT, PcodeOp.INT_LEFT -> true;
            case PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> def.getInput(0).getSize() < Math.min(4, program.getDefaultPointerSize());
            default -> false;
        };
    }

    // Empty where the value is made in a way no base stands for.
    private String baseOf(Varnode root, int depth) {
        if (root.isAddress() && root.getAddress().isMemoryAddress()) {
            return "*(0x" + Long.toHexString(root.getOffset()) + ")";
        }
        if (root.isInput()) {
            Address at = root.getAddress();
            if (root.isRegister()) {
                Register register = program.getRegister(root);
                return register != null ? register.getName() : "register:" + Long.toHexString(at.getOffset());
            }
            if (at.isStackAddress()) {
                long offset = at.getOffset();
                return "Stack[" + (offset < 0 ? "-0x" + Long.toHexString(-offset) : "0x" + Long.toHexString(offset)) + "]";
            }
            return "";
        }
        PcodeOp def = root.getDef();
        if (def == null) {
            return "";
        }
        if (def.getOpcode() == PcodeOp.CALL || def.getOpcode() == PcodeOp.CALLIND) {
            return "call(" + def.getSeqnum().getTarget() + ")";
        }
        if (def.getOpcode() != PcodeOp.LOAD || depth >= BASE_DEPTH) {
            return "";
        }
        Origin from = originOf(def.getInput(1), 0);
        if (from.indexed) {
            return "";
        }
        if (from.root.isConstant()) {
            return "*(0x" + Long.toHexString((from.root.getOffset() + from.delta) & pointerMask) + ")";
        }
        String inner = baseOf(from.root, depth + 1);
        if (inner.isEmpty()) {
            return "";
        }
        String plus = from.delta == 0 ? "" : from.delta < 0 ? "-0x" + Long.toHexString(-from.delta) : "+0x" + Long.toHexString(from.delta);
        return "*(" + inner + plus + ")";
    }

    private boolean isStackPointer(Varnode root) {
        if (stackPointer == null || !root.isInput() || !root.isRegister()) {
            return false;
        }
        Register register = program.getRegister(root);
        return register != null && register.getBaseRegister().equals(stackPointer.getBaseRegister());
    }

    private static boolean isPointer(Varnode value) {
        HighVariable high = value.getHigh();
        DataType type = high != null ? high.getDataType() : null;
        if (type instanceof TypeDef named) {
            type = named.getBaseDataType();
        }
        return type instanceof Pointer;
    }

    private static String nameOf(Varnode value) {
        HighVariable high = value.getHigh();
        String name = high != null ? high.getName() : null;
        // A temporary the decompiler did not name is called this.
        return name == null || name.equals("UNNAMED") ? "" : name;
    }

    private static long signed(Varnode constant) {
        int bits = 8 * constant.getSize();
        long value = constant.getOffset();
        return bits >= 64 ? value : (value << (64 - bits)) >> (64 - bits);
    }
}
