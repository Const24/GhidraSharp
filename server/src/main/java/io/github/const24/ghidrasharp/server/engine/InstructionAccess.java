package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/** What an instruction reads and writes by its own p-code, which a decompiler's LOAD or STORE is checked against (D157). */
final class InstructionAccess {

    // How far back the instructions the decompiler joined with one are looked for: it joins inside one block, with no call between.
    private static final int WALK_BACK = 32;

    /**
     * The part of a decompiler's access one instruction makes: {@code shift} bytes into it, {@code size} long. {@code wider}
     * says the part could not be told, and the piece is then the decompiler's whole access.
     */
    record Piece(Address at, long shift, int size, List<String> mergedWith, boolean wider) {
    }

    // One LOAD or STORE of an instruction; register is null where its address is not a register plus a constant.
    private record Own(boolean write, int size, Varnode register, long displacement) {
    }

    private record Raw(List<Own> accesses, List<Varnode> written) {
    }

    // A register as the instruction finds it plus a constant; a null register is the constant alone.
    private record Value(Varnode register, long delta) {
    }

    private static final Value UNKNOWN = new Value(null, 0);

    private record Tile(Address at, Own own) {
    }

    private final Program program;
    private final boolean bigEndian;
    private final Map<Address, Raw> read = new HashMap<>();

    InstructionAccess(Program program) {
        this.program = program;
        this.bigEndian = program.getLanguage().isBigEndian();
    }

    /** The decompiler's LOAD or STORE of {@code size} bytes, as the instructions it was made from read or write it. */
    List<Piece> piecesOf(PcodeOp op, boolean write, int size) {
        Address at = op.getSeqnum().getTarget();
        List<Piece> whole = List.of(new Piece(at, 0, size, List.of(), false));
        List<Own> own = rawOf(at).accesses().stream().filter(o -> o.write() == write).toList();
        // Nothing to hold it against, or the instruction's access is this one or one this is a piece of.
        if (own.isEmpty() || own.stream().anyMatch(o -> o.size() >= size)) {
            return whole;
        }
        Piece taken = write ? null : takenFrom(op, size, own);
        if (taken != null) {
            return List.of(taken);
        }
        List<Piece> joined = joinedAt(at, write, size, own);
        return joined != null ? joined : List.of(new Piece(at, 0, size, List.of(), true));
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
        if (part[0] + bytes > size || own.stream().noneMatch(o -> o.size() == bytes)) {
            return null;
        }
        return new Piece(load.getSeqnum().getTarget(), part[0], bytes, List.of(), false);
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
    // for back from it, on the same register while nothing writes it, and taken only where they fit together one way.
    private List<Piece> joinedAt(Address at, boolean write, int size, List<Own> own) {
        Instruction instruction = program.getListing().getInstructionAt(at);
        List<Piece> found = null;
        for (Own mine : own) {
            if (mine.register() == null) {
                continue;
            }
            List<Tile> near = new ArrayList<>();
            for (Own other : own) {
                if (other != mine && mine.register().equals(other.register())) {
                    near.add(new Tile(at, other));
                }
            }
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
                for (Own other : raw.accesses()) {
                    if (other.write() == write && mine.register().equals(other.register())) {
                        near.add(new Tile(before.getAddress(), other));
                    }
                }
                after = before;
                before = before.getPrevious();
            }
            List<Tile> tiles = tiling(new Tile(at, mine), near, size);
            if (tiles == null) {
                continue;
            }
            List<Piece> pieces = piecesOf(tiles, at, size);
            if (found != null && !found.equals(pieces)) {
                return null;
            }
            found = pieces;
        }
        return found;
    }

    // The one way mine and the accesses near it cover size bytes with no gap and no overlap, or null where there is none or two.
    private static List<Tile> tiling(Tile mine, List<Tile> near, int size) {
        List<Tile> only = null;
        long first = mine.own().displacement();
        for (long low = first + mine.own().size() - size; low <= first; low++) {
            List<Tile> tiles = new ArrayList<>();
            long next = low;
            while (next < low + size) {
                Tile fits = null;
                if (next == first) {
                    fits = mine;
                } else {
                    for (Tile tile : near) {
                        long from = tile.own().displacement();
                        boolean clear = from + tile.own().size() <= first || from >= first + mine.own().size();
                        if (from == next && clear && from + tile.own().size() <= low + size) {
                            // Two instructions that reach the same bytes: which of them the decompiler joined is not told.
                            if (fits != null && !fits.at().equals(tile.at())) {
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
                next += fits.own().size();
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
    private static List<Piece> piecesOf(List<Tile> tiles, Address at, int size) {
        long low = tiles.get(0).own().displacement();
        List<Address> instructions = tiles.stream().map(Tile::at).distinct().toList();
        if (instructions.size() == 1) {
            return List.of(new Piece(at, 0, size, List.of(), false));
        }
        List<Piece> pieces = new ArrayList<>();
        for (int i = 0; i < tiles.size(); ) {
            Tile tile = tiles.get(i);
            int bytes = 0;
            int j = i;
            for (; j < tiles.size() && tiles.get(j).at().equals(tile.at()); j++) {
                bytes += tiles.get(j).own().size();
            }
            List<String> others = instructions.stream().filter(a -> !a.equals(tile.at())).sorted().map(Address::toString).toList();
            pieces.add(new Piece(tile.at(), tile.own().displacement() - low, bytes, others, false));
            i = j;
        }
        // An instruction whose tiles do not lie together would be two rows of one instruction that name each other.
        return pieces.stream().map(Piece::at).distinct().count() == pieces.size() ? pieces : null;
    }

    private Raw rawOf(Address at) {
        return read.computeIfAbsent(at, this::readRaw);
    }

    private Raw readRaw(Address at) {
        List<Own> accesses = new ArrayList<>();
        List<Varnode> written = new ArrayList<>();
        Instruction instruction = program.getListing().getInstructionAt(at);
        if (instruction == null) {
            return new Raw(accesses, written);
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
                case PcodeOp.LOAD -> add(accesses, false, out.getSize(), valueOf(op.getInput(1), values, written));
                case PcodeOp.STORE -> add(accesses, true, op.getInput(2).getSize(), valueOf(op.getInput(1), values, written));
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
        return new Raw(accesses, written);
    }

    private static void add(List<Own> accesses, boolean write, int size, Value address) {
        Own own = address == UNKNOWN || address.register() == null
                ? new Own(write, size, null, 0)
                : new Own(write, size, address.register(), address.delta());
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
