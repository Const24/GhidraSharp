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
import java.util.stream.Stream;

/** The memory a decompiled function reads and writes, each access by the value its address is made from (D150, D151). */
final class DecompiledFieldAccess {

    static final String READ = "read";
    static final String WRITE = "write";
    static final String ADDRESS = "address";

    private static final int FOLLOW_DEPTH = 64;
    // How many loads deep a base is printed: *(*(*(ECX+0x4)+0x8)+0xc) and no further.
    private static final int BASE_DEPTH = 3;

    /**
     * A value as another value plus a constant, and what was passed on the way from one to the other. A null root is a
     * value made through a join no input has reached yet, while the joins are settled.
     */
    private record Origin(Varnode root, long delta, boolean indexed, boolean mayHaveChanged) {
        static final Origin UNREACHED = new Origin(null, 0, false, false);

        Origin plus(long more) {
            return new Origin(root, delta + more, indexed, mayHaveChanged);
        }

        Origin marked(boolean index, boolean changed) {
            return new Origin(root, delta, indexed || index, mayHaveChanged || changed);
        }

        boolean sameValueAs(Origin other) {
            return root == other.root && delta == other.delta && indexed == other.indexed;
        }

        boolean sameAs(Origin other) {
            return sameValueAs(other) && mayHaveChanged == other.mayHaveChanged;
        }
    }

    private record Kept(Address at, FieldAccessRow row) {
    }

    // A base as a row prints it, and whether a value on the way to it may have changed.
    private record Base(String text, boolean mayHaveChanged) {
        static final Base NONE = new Base("", false);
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
    // What each join holds; one absent has no input reached yet, and once settled stands for itself.
    private final IdentityHashMap<Varnode, Origin> joins = new IdentityHashMap<>();
    private boolean settled;
    private final Map<String, Kept> rows = new LinkedHashMap<>();
    private final InstructionAccess instructions;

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
        this.instructions = new InstructionAccess(program);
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
        List<PcodeOp> joins = new ArrayList<>();
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(); ops.hasNext(); ) {
            PcodeOp op = ops.next();
            if (op.getOpcode() == PcodeOp.MULTIEQUAL) {
                joins.add(op);
            }
            reader.instructions.note(op);
        }
        reader.settle(joins);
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
            case PcodeOp.LOAD -> through(op, READ, op.getInput(1), op.getOutput().getSize());
            case PcodeOp.STORE -> {
                through(op, WRITE, op.getInput(1), op.getInput(2).getSize());
                addressOf(instructions.instructionOf(op, true), op.getInput(2));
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
    // The decompiler makes one access of two instructions' and reads more than an instruction does where a type says so,
    // so a row is what the instruction at it reads or writes by its own p-code, a row for each instruction of a joined one.
    // A constant or a number a call or a store between may have written over is neither a fixed address nor an index, as a
    // pointer that starts null and a call sets through its address: the access is a row with no base, flagged, and the
    // address the start would make as its offset.
    private void through(PcodeOp op, String kind, Varnode address, int size) {
        Origin origin = originOf(address, 0);
        boolean constant = origin.root.isConstant();
        if (!origin.mayHaveChanged && (constant || origin.delta != 0 && isIndex(origin.root))) {
            return;
        }
        Base base = constant ? Base.NONE : baseOf(origin.root, 0);
        long start = constant ? signed(origin.root) : 0;
        String variable = nameOf(origin.root);
        for (InstructionAccess.Piece piece : instructions.piecesOf(op, kind.equals(WRITE), size)) {
            // From a start that is no null the offset is an address, as a search gives it: a 32-bit one with its top bit
            // set is no negative.
            long offset = start + origin.delta + piece.shift();
            add(piece.at(), kind, base, variable, start == 0 ? offset : offset & pointerMask, piece.size(), origin,
                    piece.mergedWith(), piece.wider());
        }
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
        Base base = baseOf(origin.root, 0);
        if (base.text.isEmpty()) {
            return;
        }
        add(at, ADDRESS, base, nameOf(origin.root), origin.delta, 0, origin, List.of(), false);
    }

    private void add(
            Address at, String kind, Base base, String variable, long offset, int size, Origin origin,
            List<String> mergedWith, boolean wider) {
        if (!keeps(base.text, variable, offset, size, origin.root)) {
            return;
        }
        boolean indexed = origin.indexed;
        boolean changed = origin.mayHaveChanged || base.mayHaveChanged;
        String key = at + "|" + kind + "|" + base.text + "|" + variable + "|" + offset + "|" + size + "|" + indexed;
        FieldAccessRow row = new FieldAccessRow(at.toString(), function.getEntryPoint().toString(), function.getName(true),
                kind, base.text, variable, offset, size, indexed, changed, mergedWith, wider);
        rows.merge(key, new Kept(at, row), DecompiledFieldAccess::together);
    }

    // Two operations can reach one place of one instruction, by two routes or as its own read and as half of a joined
    // one: the sure one is kept, with every instruction either was joined with.
    private static Kept together(Kept a, Kept b) {
        FieldAccessRow kept = a.row().baseMayHaveChanged() ? b.row() : a.row();
        List<String> with = Stream.concat(a.row().mergedWith().stream(), b.row().mergedWith().stream()).distinct().sorted().toList();
        boolean wider = a.row().widerThanInstruction() && b.row().widerThanInstruction();
        return new Kept(a.at(), new FieldAccessRow(kept.address(), kept.functionEntry(), kept.functionName(), kept.kind(),
                kept.base(), kept.variable(), kept.offset(), kept.size(), kept.indexed(), kept.baseMayHaveChanged(), with, wider));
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

    // What each join holds, to a fixed point, before any access is read. A join starts reached by nothing, and each round
    // meets its inputs as the joins they come through stand, so one loop inside another has one answer whichever join is
    // met first; followed from a value inside its loop, a join met another half followed and gave no base or the memory a
    // pointer was kept in. A join only moves down, from nothing to one value to none, and its flag only from clear to set,
    // so the rounds end.
    private void settle(List<PcodeOp> joinOps) {
        for (boolean moved = true; moved; ) {
            moved = false;
            known.clear();
            for (PcodeOp join : joinOps) {
                Varnode out = join.getOutput();
                Origin was = joins.get(out);
                Origin now = lowered(was, meet(join), out);
                if (now != null && (was == null || !now.sameAs(was))) {
                    joins.put(out, now);
                    moved = true;
                }
            }
        }
        known.clear();
        settled = true;
    }

    // A join whose inputs disagree stands for itself, and keeps the flag of every input: a value a call may have changed
    // came in on one of its ways.
    private Origin meet(PcodeOp join) {
        Varnode out = join.getOutput();
        Origin agreed = null;
        boolean disagree = false;
        boolean changed = false;
        for (Varnode input : join.getInputs()) {
            Origin one = originOf(input, 0);
            if (one.root == null) {
                continue;
            }
            changed |= one.mayHaveChanged;
            // An input that comes back to the join is the join, and says what the way round passed.
            if (one.root == out && one.delta == 0 && !one.indexed) {
                continue;
            }
            disagree |= agreed != null && !agreed.sameValueAs(one);
            agreed = one;
        }
        if (agreed == null) {
            return null;
        }
        return disagree ? new Origin(out, 0, false, changed) : agreed.marked(false, changed);
    }

    private static Origin lowered(Origin was, Origin now, Varnode out) {
        if (was == null || now == null) {
            return now == null ? was : now;
        }
        if (was.root == out || !was.sameValueAs(now)) {
            return new Origin(out, 0, false, was.mayHaveChanged || now.mayHaveChanged);
        }
        return was.marked(false, now.mayHaveChanged);
    }

    private Origin originOf(Varnode value, int depth) {
        Origin found = known.get(value);
        if (found == null) {
            // While a value is being followed it stands for itself, which is what a loop back to it finds.
            known.put(value, new Origin(value, 0, false, false));
            found = follow(value, depth);
            known.put(value, found);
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
                Origin held = joins.get(value);
                return held != null ? held : settled ? self : Origin.UNREACHED;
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

    // No text where the value is made in a way no base stands for.
    private Base baseOf(Varnode root, int depth) {
        if (root.isAddress() && root.getAddress().isMemoryAddress()) {
            return new Base("*(0x" + Long.toHexString(root.getOffset()) + ")", false);
        }
        if (root.isInput()) {
            Address at = root.getAddress();
            if (root.isRegister()) {
                Register register = program.getRegister(root);
                return new Base(register != null ? register.getName() : "register:" + Long.toHexString(at.getOffset()), false);
            }
            if (at.isStackAddress()) {
                long offset = at.getOffset();
                return new Base(
                        "Stack[" + (offset < 0 ? "-0x" + Long.toHexString(-offset) : "0x" + Long.toHexString(offset)) + "]", false);
            }
            return Base.NONE;
        }
        PcodeOp def = root.getDef();
        if (def == null) {
            return Base.NONE;
        }
        if (def.getOpcode() == PcodeOp.CALL || def.getOpcode() == PcodeOp.CALLIND) {
            return new Base("call(" + def.getSeqnum().getTarget() + ")", false);
        }
        // Past BASE_DEPTH the chain is still followed, for the flag alone: four loads past an out-parameter, a row lost it.
        if (def.getOpcode() != PcodeOp.LOAD || depth >= FOLLOW_DEPTH) {
            return Base.NONE;
        }
        boolean printed = depth < BASE_DEPTH;
        Origin from = originOf(def.getInput(1), 0);
        if (from.indexed) {
            return Base.NONE;
        }
        if (from.root.isConstant()) {
            // A constant a call or a store between may have replaced is no fixed address (D151), so what memory holds there
            // is no base: one level past an out-parameter, *(0x0) said the pointer was kept at address 0.
            return from.mayHaveChanged ? new Base("", true)
                    : printed ? new Base("*(0x" + Long.toHexString((from.root.getOffset() + from.delta) & pointerMask) + ")", false)
                    : Base.NONE;
        }
        Base inner = baseOf(from.root, depth + 1);
        if (inner.text.isEmpty()) {
            return inner.mayHaveChanged ? inner : Base.NONE;
        }
        // The pointer was read through a base a call or a store may have changed, so what it points at is as unsure.
        boolean changed = inner.mayHaveChanged || from.mayHaveChanged;
        if (!printed) {
            return changed ? new Base("", true) : Base.NONE;
        }
        String plus = from.delta == 0 ? "" : from.delta < 0 ? "-0x" + Long.toHexString(-from.delta) : "+0x" + Long.toHexString(from.delta);
        return new Base("*(" + inner.text + plus + ")", changed);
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
