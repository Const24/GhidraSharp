package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** What an instruction reads and writes by its own p-code, which a decompiler's LOAD or STORE is checked against (D157). */
final class InstructionAccess {

    // How far back the instructions the decompiler joined with one are looked for: it joins inside one block, with no call between.
    private static final int WALK_BACK = 32;

    /**
     * The part of a decompiler's access the instruction at {@code at} makes: {@code shift} bytes into it, {@code size} long.
     * {@code wider} says the part could not be told, and the piece is then the decompiler's whole access.
     */
    record Piece(Address at, long shift, int size, List<String> mergedWith, boolean wider) {
    }

    // One LOAD or STORE, by the instruction it is made by; register is null where its address is not a register plus a
    // constant.
    private record Own(Address from, boolean write, int size, Varnode register, long displacement) {
        boolean sameAccessAs(Own other) {
            return write == other.write && size == other.size && Objects.equals(register, other.register)
                    && displacement == other.displacement;
        }
    }

    // made: each register the instruction writes, as what it holds after, where that is a register plus a constant.
    private record Raw(List<Own> accesses, List<Varnode> written, Map<Varnode, Value> made) {
    }

    // A register as the instruction finds it plus a constant; a null register is the constant alone.
    private record Value(Varnode register, long delta) {
    }

    private static final Value UNKNOWN = new Value(null, 0);

    private final Program program;
    private final boolean bigEndian;
    private final Register stackPointer;
    private final Map<Address, Raw> read = new HashMap<>();
    // The instructions the decompiler's own LOADs and STOREs stand at.
    private final Set<Address> keptReads = new HashSet<>();
    private final Set<Address> keptWrites = new HashSet<>();

    InstructionAccess(Program program) {
        this.program = program;
        this.bigEndian = program.getLanguage().isBigEndian();
        this.stackPointer = program.getCompilerSpec().getStackPointer();
    }

    /** Takes in an op of the decompiled function before any is asked about, so that a half it keeps for itself is known. */
    void note(PcodeOp op) {
        switch (op.getOpcode()) {
            case PcodeOp.LOAD -> keptReads.add(op.getSeqnum().getTarget());
            case PcodeOp.STORE -> keptWrites.add(op.getSeqnum().getTarget());
            default -> {
            }
        }
    }

    /** The decompiler's LOAD or STORE of {@code size} bytes, as the instructions it was made from read or write it. */
    List<Piece> piecesOf(PcodeOp op, boolean write, int size) {
        Address at = op.getSeqnum().getTarget();
        List<Own> own = ownAt(at, write);
        if (own.isEmpty()) {
            return List.of(new Piece(at, 0, size, List.of(), false));
        }
        // The instruction's access is this one or one this is a piece of.
        List<Own> covering = own.stream().filter(o -> o.size() >= size).toList();
        if (!covering.isEmpty()) {
            return List.of(new Piece(instructionOf(covering, at), 0, size, List.of(), false));
        }
        Piece taken = write ? null : takenFrom(op, size, own);
        if (taken != null) {
            return List.of(taken);
        }
        List<Piece> joined = joinedAt(at, write, size, own);
        return joined != null ? joined : List.of(new Piece(instructionOf(own, at), 0, size, List.of(), true));
    }

    /** The instruction that makes the decompiler's LOAD or STORE, which is not the one it stands at where that is a branch. */
    Address instructionOf(PcodeOp op, boolean write) {
        Address at = op.getSeqnum().getTarget();
        return instructionOf(ownAt(at, write), at);
    }

    private List<Own> ownAt(Address at, boolean write) {
        return rawOf(at).accesses().stream().filter(o -> o.write() == write).toList();
    }

    // The one instruction the accesses are made by, or the one they stand at where they are made by two.
    private static Address instructionOf(List<Own> accesses, Address at) {
        List<Address> from = accesses.stream().map(Own::from).distinct().toList();
        return from.size() == 1 ? from.get(0) : at;
    }

    // A read the decompiler widened to what its pointer points at takes the instruction's bytes back out of it at once: the
    // low bytes cut from it, or a mask over it that reaches no further than the instruction read.
    private Piece takenFrom(PcodeOp load, int size, List<Own> own) {
        int[] sizes = own.stream().mapToInt(Own::size).distinct().toArray();
        long[] part = {-1, 0};
        if (!takes(load.getOutput(), size, sizes, part, 0) || part[0] < 0) {
            return null;
        }
        int bytes = (int) part[1];
        List<Own> read = own.stream().filter(o -> o.size() == bytes).toList();
        if (part[0] + bytes > size || read.isEmpty()) {
            return null;
        }
        return new Piece(instructionOf(read, load.getSeqnum().getTarget()), part[0], bytes, List.of(), false);
    }

    // Whether every use of the value takes the same bytes of it, which part then holds as where they start and how many.
    private boolean takes(Varnode value, int size, int[] sizes, long[] part, int depth) {
        Iterator<PcodeOp> uses = value.getDescendants();
        if (uses == null || !uses.hasNext() || depth > 2) {
            return false;
        }
        while (uses.hasNext()) {
            PcodeOp use = uses.next();
            long from;
            long bytes;
            switch (use.getOpcode()) {
                case PcodeOp.CAST, PcodeOp.COPY -> {
                    if (!takes(use.getOutput(), size, sizes, part, depth + 1)) {
                        return false;
                    }
                    continue;
                }
                case PcodeOp.SUBPIECE -> {
                    if (use.getInput(0) != value || !use.getInput(1).isConstant()) {
                        return false;
                    }
                    bytes = use.getOutput().getSize();
                    from = bigEndian ? size - use.getInput(1).getOffset() - bytes : use.getInput(1).getOffset();
                }
                case PcodeOp.INT_AND -> {
                    Varnode mask = use.getInput(0) == value ? use.getInput(1) : use.getInput(0);
                    // Which of two sizes the instruction read under the mask is not told.
                    if (!mask.isConstant() || sizes.length != 1 || sizes[0] >= 8 || mask.getOffset() >>> (8 * sizes[0]) != 0) {
                        return false;
                    }
                    bytes = sizes[0];
                    from = bigEndian ? size - bytes : 0;
                }
                default -> {
                    return false;
                }
            }
            if (part[0] >= 0 && (part[0] != from || part[1] != bytes)) {
                return false;
            }
            part[0] = from;
            part[1] = bytes;
        }
        return true;
    }

    // Two accesses side by side the decompiler made one of, which stands at the later instruction. The others are looked
    // for back from it, on the same register or a copy those instructions made of it, while nothing writes it, and taken
    // only where they fit together one way. A half the decompiler also keeps for itself may be only that, and the half it
    // joined an access of the same size on another register there, through a copy of the register: the join is then
    // untold. One on the stack pointer is no such half, as the decompiler holds it as a local.
    private List<Piece> joinedAt(Address at, boolean write, int size, List<Own> own) {
        Set<Address> kept = write ? keptWrites : keptReads;
        Instruction instruction = program.getListing().getInstructionAt(at);
        List<Piece> found = null;
        for (Own mine : own) {
            if (mine.register() == null) {
                continue;
            }
            List<Raw> window = new ArrayList<>();
            Instruction before = instruction.getPrevious();
            Instruction after = instruction;
            for (int i = 0; i < WALK_BACK && before != null; i++) {
                if (!before.isFallthrough() || !after.getAddress().equals(before.getFallThrough())) {
                    break;
                }
                Raw raw = rawOf(before.getAddress());
                if (raw.written().stream().anyMatch(w -> w.intersects(mine.register()))) {
                    break;
                }
                window.add(raw);
                after = before;
                before = before.getPrevious();
            }
            // A register the window copies mine's into holds the same value until written again, so an access through it
            // reaches the same bytes: a dead read on mine's register beside one through such a copy is two of one half.
            List<Own> near = new ArrayList<>();
            List<Own> rivals = new ArrayList<>();
            Set<Varnode> copies = new HashSet<>();
            for (int i = window.size() - 1; i >= 0; i--) {
                Raw raw = window.get(i);
                for (Own other : raw.accesses()) {
                    if (other.write() == write) {
                        sort(other, mine, copies, near, rivals);
                    }
                }
                for (Map.Entry<Varnode, Value> made : raw.made().entrySet()) {
                    copies.removeIf(c -> c.intersects(made.getKey()));
                    Varnode from = made.getValue().register();
                    if (from != null && made.getValue().delta() == 0 && (from.equals(mine.register()) || copies.contains(from))) {
                        copies.add(made.getKey());
                    }
                }
            }
            for (Own other : own) {
                if (other != mine) {
                    sort(other, mine, copies, near, rivals);
                }
            }
            List<Own> tiles = tiling(mine, near, size);
            if (tiles == null) {
                continue;
            }
            if (tiles.stream().anyMatch(t -> t != mine && kept.contains(t.from())
                    && rivals.stream().anyMatch(r -> r.size() == t.size()))) {
                return null;
            }
            List<Piece> pieces = piecesOf(tiles, size);
            if (found != null && !found.equals(pieces)) {
                return null;
            }
            found = pieces;
        }
        return found;
    }

    private void sort(Own other, Own mine, Set<Varnode> copies, List<Own> near, List<Own> rivals) {
        if (mine.register().equals(other.register()) || other.register() != null && copies.contains(other.register())) {
            near.add(other);
        } else if (!isStackPointer(other.register())) {
            rivals.add(other);
        }
    }

    private boolean isStackPointer(Varnode register) {
        Register named = register == null || stackPointer == null ? null : program.getRegister(register);
        return named != null && named.getBaseRegister().equals(stackPointer.getBaseRegister());
    }

    // The one way mine and the accesses near it cover size bytes with no gap and no overlap, or null where there is none or two.
    private static List<Own> tiling(Own mine, List<Own> near, int size) {
        List<Own> only = null;
        long first = mine.displacement();
        for (long low = first + mine.size() - size; low <= first; low++) {
            List<Own> tiles = new ArrayList<>();
            long next = low;
            while (next < low + size) {
                Own fits = null;
                if (next == first) {
                    fits = mine;
                } else {
                    for (Own tile : near) {
                        long from = tile.displacement();
                        boolean clear = from + tile.size() <= first || from >= first + mine.size();
                        if (from == next && clear && from + tile.size() <= low + size) {
                            // Two instructions that reach the same bytes: which of them the decompiler joined is not told.
                            if (fits != null && !fits.from().equals(tile.from())) {
                                return null;
                            }
                            fits = tile;
                        }
                    }
                }
                if (fits == null) {
                    break;
                }
                tiles.add(fits);
                next += fits.size();
            }
            if (next == low + size) {
                if (only != null) {
                    return null;
                }
                only = tiles;
            }
        }
        return only;
    }

    // One piece an instruction, as an instruction that reaches two of the tiles itself reads or writes them both.
    private static List<Piece> piecesOf(List<Own> tiles, int size) {
        long low = tiles.get(0).displacement();
        List<Address> instructions = tiles.stream().map(Own::from).distinct().toList();
        if (instructions.size() == 1) {
            return List.of(new Piece(instructions.get(0), 0, size, List.of(), false));
        }
        List<Piece> pieces = new ArrayList<>();
        for (int i = 0; i < tiles.size(); ) {
            Own tile = tiles.get(i);
            int bytes = 0;
            int j = i;
            for (; j < tiles.size() && tiles.get(j).from().equals(tile.from()); j++) {
                bytes += tiles.get(j).size();
            }
            List<String> others = instructions.stream().filter(a -> !a.equals(tile.from())).sorted().map(Address::toString).toList();
            pieces.add(new Piece(tile.from(), tile.displacement() - low, bytes, others, false));
            i = j;
        }
        // An instruction whose tiles do not lie together would be two rows of one instruction that name each other.
        return pieces.stream().map(Piece::at).distinct().count() == pieces.size() ? pieces : null;
    }

    private Raw rawOf(Address at) {
        // Not computeIfAbsent: a branch reads the instructions in its delay slots on the way, which would change the map
        // inside its own computation.
        Raw raw = read.get(at);
        if (raw == null) {
            raw = readRaw(at);
            read.put(at, raw);
        }
        return raw;
    }

    private Raw readRaw(Address at) {
        List<Own> accesses = new ArrayList<>();
        List<Varnode> written = new ArrayList<>();
        Instruction instruction = program.getListing().getInstructionAt(at);
        if (instruction == null) {
            return new Raw(accesses, written, Map.of());
        }
        // A branch's p-code holds what the instructions in its delay slots do, and the decompiler puts that at the branch:
        // an access one of them makes by its own p-code is that instruction's.
        List<Own> slots = new ArrayList<>();
        Instruction slot = instruction.getNext();
        for (int i = 0; i < instruction.getDelaySlotDepth() && slot != null && slot.isInDelaySlot(); i++) {
            slots.addAll(rawOf(slot.getAddress()).accesses());
            slot = slot.getNext();
        }
        Map<Varnode, Value> values = new HashMap<>();
        for (PcodeOp op : instruction.getPcode()) {
            Varnode out = op.getOutput();
            Value made = UNKNOWN;
            switch (op.getOpcode()) {
                case PcodeOp.COPY -> made = valueOf(op.getInput(0), values, written);
                case PcodeOp.INT_ADD -> {
                    Value a = valueOf(op.getInput(0), values, written);
                    Value b = valueOf(op.getInput(1), values, written);
                    if (a != UNKNOWN && b != UNKNOWN && (a.register() == null || b.register() == null)) {
                        made = new Value(a.register() != null ? a.register() : b.register(), a.delta() + b.delta());
                    }
                }
                case PcodeOp.INT_SUB -> {
                    Value a = valueOf(op.getInput(0), values, written);
                    Value b = valueOf(op.getInput(1), values, written);
                    if (a != UNKNOWN && b != UNKNOWN && b.register() == null) {
                        made = new Value(a.register(), a.delta() - b.delta());
                    }
                }
                case PcodeOp.LOAD -> add(accesses, slots, at, false, out.getSize(), valueOf(op.getInput(1), values, written));
                case PcodeOp.STORE ->
                    add(accesses, slots, at, true, op.getInput(2).getSize(), valueOf(op.getInput(1), values, written));
                default -> {
                }
            }
            if (out != null) {
                values.put(out, made);
                if (!out.isUnique()) {
                    written.add(out);
                }
            }
        }
        Map<Varnode, Value> made = new LinkedHashMap<>();
        for (Varnode register : written) {
            made.put(register, values.get(register));
        }
        return new Raw(accesses, written, made);
    }

    private static void add(List<Own> accesses, List<Own> slots, Address at, boolean write, int size, Value address) {
        Own own = address == UNKNOWN || address.register() == null
                ? new Own(at, write, size, null, 0)
                : new Own(at, write, size, address.register(), address.delta());
        Own slot = slots.stream().filter(own::sameAccessAs).findFirst().orElse(null);
        own = slot != null ? slot : own;
        if (!accesses.contains(own)) {
            accesses.add(own);
        }
    }

    private static Value valueOf(Varnode value, Map<Varnode, Value> values, List<Varnode> written) {
        if (value.isConstant()) {
            int bits = 8 * value.getSize();
            long offset = value.getOffset();
            return new Value(null, bits >= 64 ? offset : (offset << (64 - bits)) >> (64 - bits));
        }
        Value made = values.get(value);
        if (made != null) {
            return made;
        }
        // A register the instruction wrote a part of is no longer what it found there.
        if (!value.isRegister() || written.stream().anyMatch(w -> w.intersects(value))) {
            return UNKNOWN;
        }
        return new Value(value, 0);
    }
}
