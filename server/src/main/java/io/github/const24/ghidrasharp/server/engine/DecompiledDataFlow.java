package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.CallArgumentValue;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** What a decompiled function's data flow says: the values a call passes, and what the function reads at entry (D137). */
final class DecompiledDataFlow {

    private static final int FOLD_DEPTH = 8;
    private static final int TARGET_VALUE_CHARACTERS = 200;

    private DecompiledDataFlow() {
    }

    /** The call the decompiled code makes at {@code at}, or null where the decompiler kept none there. */
    static PcodeOp callAt(HighFunction high, Address at) {
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(at); ops.hasNext(); ) {
            PcodeOp op = ops.next();
            if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) {
                return op;
            }
        }
        return null;
    }

    /** What a decompiled call passes, and the calling convention named where a place comes from one, else empty. */
    record Passed(List<CallArgumentValue> arguments, String convention) {
    }

    /** The function a decompiled direct call goes to; null for a call through a computed address, or where none starts. */
    static Function calledBy(PcodeOp call, Program program) {
        return call.getOpcode() == PcodeOp.CALL ? program.getFunctionManager().getFunctionAt(call.getInput(0).getAddress()) : null;
    }

    static Passed argumentsOf(PcodeOp call, Program program) {
        Function called = calledBy(call, program);
        // A signature the program records is the one the decompiler passes the call by; with none it guessed the arguments,
        // and the convention's rule is all that says where each goes (D137).
        Parameter[] recorded = called != null && called.getSignatureSource() != SourceType.DEFAULT
                ? called.getParameters()
                : new Parameter[0];
        PrototypeModel convention = called != null && called.getCallingConvention() != null
                ? called.getCallingConvention()
                : program.getCompilerSpec().getDefaultCallingConvention();
        Register stackPointer = program.getCompilerSpec().getStackPointer();
        // Input 0 is where the call goes; what it passes follows.
        int count = call.getNumInputs() - 1;
        VariableStorage[] placed = null;
        boolean byConvention = false;
        List<CallArgumentValue> out = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            Varnode value = call.getInput(i + 1);
            HighVariable high = value.getHigh();
            DataType type = high != null ? high.getDataType() : null;
            Long constant = constantOf(value, 0);
            String targetName = "";
            String targetValue = "";
            if (constant != null) {
                Address place = placeAt(program, constant);
                if (place != null) {
                    Symbol symbol = program.getSymbolTable().getPrimarySymbol(place);
                    targetName = symbol != null ? symbol.getName(true) : "";
                    Data data = program.getListing().getDefinedDataAt(place);
                    targetValue = data != null ? cut(data.getDefaultValueRepresentation()) : "";
                }
            }
            VariableStorage storage = null;
            String source = "";
            if (i < recorded.length) {
                storage = recorded[i].getVariableStorage();
                source = RECORDED;
            } else if (convention != null) {
                if (placed == null) {
                    placed = convention.getStorageLocations(program, typesOf(call), false);
                }
                // The first place is the return value's.
                storage = i + 1 < placed.length ? placed[i + 1] : null;
                source = CONVENTION;
            }
            boolean placedThere = storage != null && storage.isValid() && !storage.isUnassignedStorage() && !storage.isBadStorage();
            byConvention |= placedThere && source.equals(CONVENTION);
            out.add(new CallArgumentValue(
                    i,
                    type != null ? type.getDisplayName() : "",
                    constant != null ? Long.toHexString(constant) : null,
                    nameOf(high),
                    targetName,
                    targetValue,
                    placedThere ? storage.toString() : "",
                    placedThere ? source : "",
                    frameOffsetOf(value, stackPointer, program)));
        }
        return new Passed(out, byConvention ? convention.getName() : "");
    }

    static final String RECORDED = "recorded";
    static final String CONVENTION = "convention";

    // The return first, as the convention places it, then each argument at the decompiler's type, or at its size where it
    // has none.
    private static DataType[] typesOf(PcodeOp call) {
        DataType[] types = new DataType[call.getNumInputs()];
        types[0] = VoidDataType.dataType;
        for (int i = 1; i < call.getNumInputs(); i++) {
            Varnode value = call.getInput(i);
            HighVariable high = value.getHigh();
            DataType type = high != null ? high.getDataType() : null;
            types[i] = type != null && type.getLength() == value.getSize() ? type : Undefined.getUndefinedDataType(value.getSize());
        }
        return types;
    }

    /**
     * Where the value is the stack pointer the function had at its entry plus a constant, through copies, casts and sums:
     * that constant, the offset in the function's frame. Null for any other value.
     */
    static Long frameOffsetOf(Varnode value, Register stackPointer, Program program) {
        long offset = 0;
        Varnode at = value;
        for (int depth = 0; depth < FOLD_DEPTH; depth++) {
            if (at.isInput()) {
                Register register = at.isRegister() ? program.getRegister(at) : null;
                return register != null && stackPointer != null
                        && register.getBaseRegister().equals(stackPointer.getBaseRegister()) ? offset : null;
            }
            PcodeOp def = at.getDef();
            if (def == null) {
                return null;
            }
            switch (def.getOpcode()) {
                case PcodeOp.COPY, PcodeOp.CAST -> at = def.getInput(0);
                case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);
                    if (b.isConstant()) {
                        offset += signed(b);
                        at = a;
                    } else if (a.isConstant()) {
                        offset += signed(a);
                        at = b;
                    } else {
                        return null;
                    }
                }
                case PcodeOp.INT_SUB -> {
                    if (!def.getInput(1).isConstant()) {
                        return null;
                    }
                    offset -= signed(def.getInput(1));
                    at = def.getInput(0);
                }
                case PcodeOp.PTRADD -> {
                    if (!def.getInput(1).isConstant() || !def.getInput(2).isConstant()) {
                        return null;
                    }
                    offset += signed(def.getInput(1)) * signed(def.getInput(2));
                    at = def.getInput(0);
                }
                default -> {
                    return null;
                }
            }
        }
        return null;
    }

    private static long signed(Varnode constant) {
        int bits = 8 * constant.getSize();
        long value = constant.getOffset();
        return bits >= 64 ? value : (value << (64 - bits)) >> (64 - bits);
    }

    /**
     * The value, where it folds from constants alone. A stack address does not: it folds through the stack pointer, which
     * is no constant, so a pointer to a local is not taken for a number. Masked to the value's size, so unsigned.
     */
    static Long constantOf(Varnode value, int depth) {
        if (value.isConstant()) {
            return value.getOffset() & mask(value.getSize());
        }
        PcodeOp def = value.getDef();
        if (def == null || depth >= FOLD_DEPTH) {
            return null;
        }
        Long folded = switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> constantOf(def.getInput(0), depth + 1);
            case PcodeOp.INT_SEXT -> signExtended(def.getInput(0), depth);
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> both(def, depth, Long::sum);
            case PcodeOp.INT_SUB -> both(def, depth, (a, b) -> a - b);
            case PcodeOp.INT_MULT -> both(def, depth, (a, b) -> a * b);
            case PcodeOp.INT_AND -> both(def, depth, (a, b) -> a & b);
            case PcodeOp.INT_OR -> both(def, depth, (a, b) -> a | b);
            case PcodeOp.INT_XOR -> both(def, depth, (a, b) -> a ^ b);
            case PcodeOp.INT_LEFT -> both(def, depth, (a, b) -> b < 64 ? a << b : 0L);
            case PcodeOp.PTRADD -> pointerSum(def, depth);
            case PcodeOp.SUBPIECE -> both(def, depth, (a, b) -> b < 8 ? a >>> (8 * b) : 0L);
            case PcodeOp.MULTIEQUAL -> sameOnEveryPath(def, depth);
            default -> null;
        };
        return folded == null ? null : folded & mask(value.getSize());
    }

    /**
     * Each register and stack location whose value at entry the decompiled code reads, as "ECX:4" or "Stack[0x4]:4", in
     * address order. The stack pointer is left out, as every function has it; so is what only an INDIRECT reads, which is
     * the decompiler saying a call might use it, not the function using it.
     */
    static List<String> inputsOf(HighFunction high, Program program) {
        Register stackPointer = program.getCompilerSpec().getStackPointer();
        Map<String, String> found = new TreeMap<>();
        for (Iterator<PcodeOpAST> ops = high.getPcodeOps(); ops.hasNext(); ) {
            PcodeOp op = ops.next();
            if (op.getOpcode() == PcodeOp.INDIRECT) {
                continue;
            }
            for (Varnode input : op.getInputs()) {
                if (input == null || !input.isInput()) {
                    continue;
                }
                Address at = input.getAddress();
                String key = "%s:%016x:%04x".formatted(at.getAddressSpace().getName(), at.getOffset(), input.getSize());
                if (input.isRegister()) {
                    Register register = program.getRegister(input);
                    if (register != null && stackPointer != null && register.getBaseRegister().equals(stackPointer.getBaseRegister())) {
                        continue;
                    }
                    String name = register != null ? register.getName() : "register:" + Long.toHexString(at.getOffset());
                    found.put(key, name + ":" + input.getSize());
                } else if (at.isStackAddress()) {
                    long offset = at.getOffset();
                    String place = offset < 0 ? "-0x" + Long.toHexString(-offset) : "0x" + Long.toHexString(offset);
                    found.put(key, "Stack[" + place + "]:" + input.getSize());
                }
            }
        }
        return List.copyOf(found.values());
    }

    private static Long both(PcodeOp def, int depth, java.util.function.BinaryOperator<Long> combine) {
        Long a = constantOf(def.getInput(0), depth + 1);
        Long b = a == null ? null : constantOf(def.getInput(1), depth + 1);
        return b == null ? null : combine.apply(a, b);
    }

    private static Long signExtended(Varnode narrow, int depth) {
        Long value = constantOf(narrow, depth + 1);
        if (value == null || narrow.getSize() >= 8) {
            return value;
        }
        int shift = 64 - 8 * narrow.getSize();
        return (value << shift) >> shift;
    }

    // PTRADD is base + index * element size, the third input being the size.
    private static Long pointerSum(PcodeOp def, int depth) {
        Long base = constantOf(def.getInput(0), depth + 1);
        Long index = base == null ? null : constantOf(def.getInput(1), depth + 1);
        Long size = index == null ? null : constantOf(def.getInput(2), depth + 1);
        return size == null ? null : base + index * size;
    }

    private static Long sameOnEveryPath(PcodeOp def, int depth) {
        Long agreed = null;
        for (Varnode input : def.getInputs()) {
            Long value = constantOf(input, depth + 1);
            if (value == null || (agreed != null && !agreed.equals(value))) {
                return null;
            }
            agreed = value;
        }
        return agreed;
    }

    // The number read as an address of the program's memory, where the program has one there.
    private static Address placeAt(Program program, long value) {
        try {
            Address place = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
            return program.getMemory().contains(place) ? place : null;
        } catch (Exception outOfSpace) {
            return null;
        }
    }

    private static String nameOf(HighVariable high) {
        String name = high != null ? high.getName() : null;
        // A constant has no name, and a temporary the decompiler did not name is called this.
        return name == null || name.equals("UNNAMED") ? "" : name;
    }

    private static String cut(String text) {
        return text.length() <= TARGET_VALUE_CHARACTERS ? text : text.substring(0, TARGET_VALUE_CHARACTERS);
    }

    private static long mask(int size) {
        return size >= 8 ? -1L : (1L << (8 * size)) - 1;
    }
}
