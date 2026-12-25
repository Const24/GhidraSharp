package io.github.const24.ghidrasharp.server;

import io.github.const24.ghidrasharp.proto.*;
import io.github.const24.ghidrasharp.server.service.GhidraSharpServiceImpl;
import io.grpc.Context;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.MetadataUtils;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Exercises {@link GhidraSharpServiceImpl} over an in-process gRPC channel with a
 * {@link FakeEngine}, asserting the engine-result → proto mapping. No Ghidra.
 */
class GhidraSharpServiceImplTest {

    private Server server;
    private ManagedChannel channel;
    private GhidraSharpServiceGrpc.GhidraSharpServiceBlockingStub stub;
    private FakeEngine engine;

    @BeforeEach
    void start() throws Exception {
        String name = InProcessServerBuilder.generateName();
        engine = new FakeEngine();
        server = InProcessServerBuilder.forName(name).directExecutor()
                .addService(GhidraSharpServiceImpl.definition(engine))
                .build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor().build();
        stub = GhidraSharpServiceGrpc.newBlockingStub(channel);
    }

    @AfterEach
    void stop() {
        channel.shutdownNow();
        server.shutdownNow();
    }

    @Test
    void a_linkage_failure_in_an_engine_call_reaches_the_client_with_its_cause() {
        // A Ghidra jar missing or from another version throws an Error, which nothing in the engine or
        // the service catches, and gRPC alone turns that into a bare UNKNOWN with no description.
        engine.openFails = new NoClassDefFoundError("ghidra/framework/Missing");

        var failure = assertThrows(io.grpc.StatusRuntimeException.class,
                () -> stub.openProgram(OpenProgramRequest.getDefaultInstance()));

        assertEquals(io.grpc.Status.Code.INTERNAL, failure.getStatus().getCode());
        assertTrue(failure.getStatus().getDescription().contains("ghidra/framework/Missing"));
    }

    @Test
    void ping_reports_the_engine_version() {
        PingReply r = stub.ping(PingRequest.newBuilder().setMessage("hi").build());
        assertEquals("test-version", r.getGhidraVersion());
    }

    // The number a client is refused on, from the file a launcher reads with no JVM: the reply and the file are one.
    @Test
    void ping_carries_the_wire_revision_the_resource_holds() throws Exception {
        try (java.io.InputStream in = GhidraSharpServiceImpl.class.getResourceAsStream("/wire-revision")) {
            int inTheFile = Integer.parseInt(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII).trim());

            assertEquals(true, inTheFile > 0);
            assertEquals(inTheFile, stub.ping(PingRequest.newBuilder().build()).getWireRevision());
        }
    }

    @Test
    void ping_says_whether_a_script_holds_the_engine() {
        PingRequest hello = PingRequest.newBuilder().build();
        assertEquals(false, stub.ping(hello).getScriptRunning());
        engine.scriptRunning = true;
        assertEquals(true, stub.ping(hello).getScriptRunning());
    }

    @Test
    void listFunctions_maps_fields_and_calls() {
        ListFunctionsReply r = stub.listFunctions(ListFunctionsRequest.newBuilder().setIncludeCalls(true).build());
        assertTrue(r.getSuccess());
        assertEquals(1, r.getFunctionsCount());
        FunctionInfo fn = r.getFunctions(0);
        assertEquals("fn1", fn.getName());
        assertEquals(20L, fn.getSize());
        assertEquals(2, fn.getParameterCount());
        assertEquals(List.of("callee_a", "callee_b"), fn.getCallsList());
        assertEquals(List.of("00002000", "EXTERNAL:00000001"), fn.getCallEntriesList());
        assertEquals("callee_a", fn.getThunkTargetName());
        assertEquals("00002000", fn.getThunkTargetEntry());
        assertEquals(2, fn.getBodyCount());
        assertEquals("00000f00", fn.getBody(0).getStart());
        assertEquals("0000100f", fn.getBody(1).getEnd());
    }

    @Test
    void a_name_several_functions_have_comes_back_with_every_entry() {
        FunctionDetailReply function = stub.getFunction(FunctionRequest.newBuilder().setName("shared").build());
        assertFalse(function.getSuccess());
        assertEquals(List.of("00001000", "00002000"), function.getAmbiguousEntriesList());

        DecompileReply decompile = stub.decompileFunction(DecompileRequest.newBuilder().setName("shared").build());
        assertFalse(decompile.getSuccess());
        assertEquals(List.of("00001000", "00002000"), decompile.getAmbiguousEntriesList());
    }

    @Test
    void describeAddress_maps_block_and_function() {
        DescribeAddressReply r = stub.describeAddress(DescribeAddressRequest.newBuilder().setAddress("0x1008").build());
        assertTrue(r.getSuccess());
        assertEquals("00001008", r.getAddress());
        assertEquals(".text", r.getMemoryBlock());
        assertEquals("fn1", r.getFunctionName());
        assertEquals("00001000", r.getFunctionEntry());
        assertEquals("instruction", r.getCodeUnit());
        assertEquals("00001006", r.getCodeUnitStart());
        assertEquals("", r.getLastAddress());
        assertEquals("the last of 8", stub.describeAddress(
                DescribeAddressRequest.newBuilder().setAddress("0x1008").setLength(8).build()).getLastAddress());
    }

    // Unset and zero differ: zero says an instruction starts at the address, unset that nothing measured it.
    @Test
    void getInstructions_says_how_far_an_address_order_read_went_before_its_first_row() {
        InstructionsReply counted = stub.getInstructions(
                InstructionsRequest.newBuilder().setAddress("0x0ffe").setMaxInstructions(5).build());
        InstructionsReply whole = stub.getInstructions(InstructionsRequest.newBuilder().setAddress("0x0ffe").build());

        assertTrue(counted.hasSkippedBytes());
        assertEquals(2L, counted.getSkippedBytes());
        assertFalse(whole.hasSkippedBytes());
    }

    // A negative offset is the common one, and a place no variable holds keeps its offset with both names empty.
    @Test
    void getInstructions_gives_each_stack_place_a_row_refers_to_with_the_variable_holding_it() {
        InstructionsReply r = stub.getInstructions(InstructionsRequest.newBuilder().setAddress("0x1000").build());

        List<ListingStackVariable> places = r.getInstructions(0).getStackVariablesList();
        assertEquals(2, places.size());
        assertEquals(-8L, places.get(0).getFrameOffset());
        assertEquals("local_8", places.get(0).getName());
        assertEquals("Stack[-0x8]:4", places.get(0).getStorage());
        assertEquals(-0x14L, places.get(1).getFrameOffset());
        assertEquals("", places.get(1).getName());
        assertEquals("", places.get(1).getStorage());
    }

    @Test
    void getInstructions_gives_the_constants_a_row_holds() {
        InstructionsReply r = stub.getInstructions(InstructionsRequest.newBuilder().setAddress("0x1000").build());

        assertEquals(List.of("0x10"), r.getInstructions(0).getConstantsList());
    }

    // Each flag reads as false when dropped, which is the answer for a plain operand.
    @Test
    void getInstructions_says_of_each_operand_what_masks_it() {
        InstructionsReply r = stub.getInstructions(InstructionsRequest.newBuilder().setAddress("0x1000").build());

        var operands = r.getInstructions(0).getOperandsList();
        assertEquals(List.of("r1", "0x1028"), operands.stream().map(o -> o.getText()).toList());
        assertFalse(operands.get(0).getIsAddress() || operands.get(0).getPcRelative() || operands.get(0).getFlowTarget());
        assertTrue(operands.get(1).getIsAddress() && operands.get(1).getPcRelative() && operands.get(1).getFlowTarget());
        assertEquals(List.of("", ","), operands.stream().map(o -> o.getSeparatorBefore()).toList());
        assertEquals(List.of("r1", "ADDR"), operands.stream().map(o -> o.getMaskedText()).toList());
    }

    @Test
    void getReferencesTo_maps_xref() {
        ReferencesReply r = stub.getReferencesTo(ReferencesRequest.newBuilder().setAddress("00001000").build());
        Reference ref = r.getReferences(0);
        assertEquals("00001100", ref.getFromAddress());
        assertEquals("00001000", ref.getToAddress());
        assertEquals("UNCONDITIONAL_CALL", ref.getReferenceType());
        assertTrue(ref.getIsCall());
    }

    @Test
    void getFunctionReferences_maps_xrefs() {
        ReferencesReply r = stub.getFunctionReferences(ReferencesRequest.newBuilder().setAddress("00001000").build());
        assertTrue(r.getSuccess());
        Reference ref = r.getReferences(0);
        assertEquals("00001100", ref.getFromAddress());
        assertEquals("00001000", ref.getToAddress());
        assertTrue(ref.getIsCall());
        assertFalse(ref.getTailCall());
    }

    @Test
    void listReferences_carries_the_range_and_maps_the_page() {
        ListReferencesReply r = stub.listReferences(ListReferencesRequest.newBuilder()
                .setStart("00002000").setEnd("00002fff").setDirection("to").setSkip(3).setLimit(7).build());
        assertTrue(r.getSuccess());
        Reference ref = r.getReferences(0);
        assertEquals("00002000", ref.getFromAddress());
        assertEquals("00002fff", ref.getToAddress());
        assertEquals("to", ref.getReferenceType());
        assertTrue(ref.getTailCall());
        assertEquals("7", r.getNextStart());
        assertEquals(4, r.getNextSkip());
    }

    // One read for the other names an address that is not in the program, which nothing refers to.
    @Test
    void listImports_gives_the_slot_and_the_recorded_address_apart() {
        ListImportsReply r = stub.listImports(ListImportsRequest.newBuilder().build());
        assertTrue(r.getSuccess());
        ImportInfo row = r.getImports(0);
        assertEquals("EXTERNAL:00000001", row.getExternalAddress());
        assertEquals("00002090", row.getResolvedAddress());
        assertEquals("00402004", row.getSlotAddress());
    }

    @Test
    void listComments_carries_the_range_and_maps_the_page() {
        ListCommentsReply r = stub.listComments(ListCommentsRequest.newBuilder()
                .setStart("00002000").setEnd("00002fff").setLimit(7).build());
        assertTrue(r.getSuccess());
        AddressComments row = r.getComments(0);
        assertEquals("00002000", row.getAddress());
        assertEquals("end of line", row.getEol());
        assertEquals("after", row.getPost());
        assertEquals("", row.getPlate());
        assertEquals("00002fff", row.getRepeatable());
        assertEquals("7", r.getNextStart());
    }

    @Test
    void listDataItems_carries_the_range_and_type() {
        ListDataItemsReply r = stub.listDataItems(ListDataItemsRequest.newBuilder()
                .setStart("00003000").setEnd("0000300f").setDataType("pointer").setLimit(4).build());
        assertTrue(r.getSuccess());
        DataItem item = r.getItems(0);
        assertEquals("00003000", item.getAddress());
        assertEquals("pointer", item.getDataType());
        assertEquals("0000300f", item.getValue());
        assertEquals(4, item.getLength());
        assertEquals("00001000", item.getPointerTarget());
        assertEquals("00003010", r.getNextStart());
    }

    @Test
    void findValues_carries_the_search_and_maps_matches_and_coverage() {
        FindValuesReply r = stub.findValues(FindValuesRequest.newBuilder()
                .setMinValue(0xFFFF8000L).setMaxValue(0xFFFFBFFFL).setValueSize(4).setAlignment(2)
                .setStart("00001000").setEnd("00001fff").setLimit(9).build());
        assertTrue(r.getSuccess());
        ValueMatch m = r.getMatches(0);
        assertEquals("00001000", m.getAddress());
        assertEquals(0xFFFFBFFFL, m.getValue());
        assertEquals("00001fff", m.getBlock());
        assertEquals("w4", m.getFunctionName());
        assertEquals("a2", m.getFunctionEntry());
        assertEquals("undefined", m.getCodeUnit());
        assertEquals("ffff8000", m.getCodeUnitStart());
        assertEquals(0L, m.getRunCount());
        assertEquals("", m.getRunLast());
        assertEquals(5, m.getReferrerCount());
        assertEquals("00002004", m.getReferrers(0).getFromAddress());
        assertEquals("READ", m.getReferrers(0).getReferenceType());
        assertEquals("loader", m.getReferrers(0).getFunctionName());
        assertEquals("00002000", m.getReferrers(0).getFunctionEntry());
        ValueMatch run = stub.findValues(FindValuesRequest.newBuilder().setRuns(true).build()).getMatches(0);
        assertEquals(3L, run.getRunCount());
        assertEquals("00001008", run.getRunLast());
        assertEquals("9", r.getNextStart());
        assertEquals(16L, r.getSearchedBytes());
        assertEquals(".text", r.getSearchedBlocks(0).getName());
        assertEquals(".bss", r.getSkippedUninitialized(0).getName());
        assertEquals(".comment", r.getSkippedNotLoaded(0).getName());
        assertEquals("view", r.getSkippedMapped(0).getName());
    }

    @Test
    void decompileFunction_maps_result() {
        DecompileReply r = stub.decompileFunction(DecompileRequest.newBuilder().setAddress("0x1000").build());
        assertTrue(r.getSuccess());
        assertEquals("void fn(void)", r.getSignature());
        assertEquals("00001000", r.getEntryAddress());
        assertEquals(List.of("ECX:4", "Stack[0x4]:4"), r.getInputsList());
    }

    // A zero is a constant like any other, so only an unset field may say a value is not one; so is a frame offset of 0.
    @Test
    void callArguments_maps_each_site_and_leaves_a_value_that_is_no_constant_unset() {
        CallArgumentsReply r = stub.callArguments(
                CallArgumentsRequest.newBuilder().setAddress("1040").setOffset(5).setLimit(2).build());

        assertTrue(r.getSuccess());
        assertEquals(5, engine.callArgumentsOffset);
        assertEquals(2, engine.callArgumentsLimit);
        assertEquals("", engine.callArgumentsCallSite);
        assertEquals("00001040", r.getFunctionEntry());
        assertEquals(7, r.getTotal());
        assertEquals(2, r.getOtherReferences());
        CallSite first = r.getSites(0);
        assertEquals("caller", first.getCallerName());
        assertEquals("__stdcall", first.getConvention());
        assertEquals("404000", first.getArguments(0).getConstant());
        assertEquals("s_hello_00404000", first.getArguments(0).getTargetName());
        assertEquals("ECX:4", first.getArguments(0).getStorage());
        assertEquals("recorded", first.getArguments(0).getStorageSource());
        assertFalse(first.getArguments(0).hasFrameOffset());
        assertFalse(first.getArguments(1).hasConstant());
        assertEquals("convention", first.getArguments(1).getStorageSource());
        assertTrue(first.getArguments(1).hasFrameOffset());
        assertEquals(0L, first.getArguments(1).getFrameOffset());
        assertEquals("iVar1", first.getArguments(2).getVariable());
        assertEquals(2, first.getArguments(2).getIndex());
        assertEquals("", first.getArguments(2).getStorage());
        assertEquals(-8L, first.getArguments(2).getFrameOffset());
        assertEquals("no function holds this call", r.getSites(1).getError());
        assertEquals("", r.getSites(1).getConvention());
    }

    @Test
    void callArguments_passes_a_call_site_to_the_engine() {
        stub.callArguments(CallArgumentsRequest.newBuilder().setCallSite("1008").build());

        assertEquals("1008", engine.callArgumentsCallSite);
    }

    // Offset 0 is a field like any other, so only an unset field may ask for every offset.
    @Test
    void fieldAccess_passes_an_unset_offset_as_none_and_a_zero_as_zero_and_maps_each_row() {
        FieldAccessReply every = stub.fieldAccess(FieldAccessRequest.newBuilder().addAddresses("1000").setMaxRows(7).build());
        assertNull(engine.fieldAccessFilter.fieldOffset());
        assertEquals(List.of("1000"), engine.fieldAccessAddresses);
        assertEquals(7, engine.fieldAccessMaxRows);

        stub.fieldAccess(FieldAccessRequest.newBuilder().setBase("ECX").setFieldOffset(0).setFieldSize(4).build());
        assertEquals(0L, engine.fieldAccessFilter.fieldOffset());
        assertEquals("ECX", engine.fieldAccessFilter.base());
        assertEquals(4, engine.fieldAccessFilter.fieldSize());

        assertTrue(every.getSuccess());
        assertEquals(9, every.getTotal());
        assertEquals(2, every.getFunctionsRead());
        assertEquals("rows", every.getStoppedBy());
        FieldAccessRow read = every.getAccesses(0);
        assertEquals("00001004", read.getAddress());
        assertEquals("reader", read.getFunctionName());
        assertEquals("read", read.getKind());
        assertEquals("ECX", read.getBase());
        assertEquals("param_1", read.getVariable());
        assertEquals(0x1c, read.getOffset());
        assertEquals(4, read.getSize());
        assertEquals(List.of("00001008"), read.getMergedWithList());
        assertFalse(read.getWiderThanInstruction());
        FieldAccessRow write = every.getAccesses(1);
        assertTrue(write.getMergedWithList().isEmpty());
        assertTrue(write.getWiderThanInstruction());
        assertEquals(-8, write.getOffset());
        assertTrue(write.getIndexed());
        assertTrue(write.getBaseMayHaveChanged());
        assertEquals("the function did not decompile: timeout", every.getFailures(0).getError());
        assertEquals("00002000", every.getFailures(0).getFunctionEntry());
    }

    @Test
    void decompileFunction_as_an_entry_goes_to_its_own_call_and_says_no_function_holds_it() {
        DecompileReply plain = stub.decompileFunction(DecompileRequest.newBuilder().setAddress("0x1000").build());
        assertFalse(plain.getNoFunction());

        DecompileReply r = stub.decompileFunction(DecompileRequest.newBuilder().setAddress("00003000").setAsEntry(true).build());
        assertTrue(r.getSuccess());
        assertEquals("int f(void)", r.getSignature());
        assertEquals("00003000", r.getEntryAddress());
        assertTrue(r.getNoFunction());

        DecompileReply named = stub.decompileFunction(DecompileRequest.newBuilder().setName("f").setAsEntry(true).build());
        assertFalse(named.getSuccess());
        assertTrue(named.getError().contains("as_entry"), named.getError());
    }

    private static io.github.const24.ghidrasharp.server.engine.GhidraEngine.ContextValue stated(
            String register, long value, String start, String end) {
        return new io.github.const24.ghidrasharp.server.engine.GhidraEngine.ContextValue(register, value, start, end);
    }

    @Test
    void decodeInstructions_passes_its_request_and_maps_each_row_and_the_stop() {
        DecodeInstructionsReply r = stub.decodeInstructions(DecodeInstructionsRequest.newBuilder()
                .setAddress("00001000").setCount(1).setLanguageId("SuperH:BE:32:SH-2A").build());
        assertTrue(r.getSuccess());
        assertEquals("SuperH:BE:32:SH-2A", r.getLanguageId());
        assertEquals("00001002", r.getStoppedAt());
        assertEquals("count", r.getStopReason());
        DecodedInstruction row = r.getInstructions(0);
        assertEquals("00001000", row.getAddress());
        assertEquals("mov", row.getMnemonic());
        assertEquals("mov #0x1,r0", row.getRepresentation());
        assertEquals(2, row.getRawBytes().size());
        assertEquals("FALL_THROUGH", row.getFlow());
        assertEquals("undefined", row.getInListing());

        assertEquals(List.of(), engine.decodeContext);

        DecodeInstructionsReply own = stub.decodeInstructions(DecodeInstructionsRequest.newBuilder()
                .setAddress("00001000")
                .addContext(ContextValue.newBuilder().setRegister("vle").setValue(1))
                .addContext(ContextValue.newBuilder().setRegister("mode").setValue(-1L).setStart("1000").setEnd("1fff"))
                .build());
        assertEquals("SuperH:BE:32:SH-2", own.getLanguageId());
        assertEquals("undecodable", own.getStopReason());
        // The value is unsigned on the wire and the engine reads the same 64 bits as unsigned.
        assertEquals(
                List.of(stated("vle", 1, "", ""), stated("mode", -1L, "1000", "1fff")),
                engine.decodeContext);
    }

    @Test
    void getFlowBody_passes_its_request_and_maps_the_body_its_instructions_calls_and_stops() {
        FlowBodyReply r = stub.getFlowBody(FlowBodyRequest.newBuilder().setAddress("00002000").setMaxInstructions(40).build());
        assertTrue(r.getSuccess());
        assertEquals(40, engine.flowBodyMaxInstructions);
        assertEquals("", r.getHeldBy());
        assertEquals("00002000", r.getEntry());
        assertEquals(2, r.getBodyCount());
        assertEquals("00002010", r.getBody(1).getStart());
        assertEquals("00002011", r.getBody(1).getEnd());
        assertEquals(8L, r.getSize());
        assertEquals(1, r.getDecodedInstructions());
        assertEquals(List.of("helper"), r.getCallsList());
        assertEquals(List.of("00003000"), r.getCallEntriesList());
        assertTrue(r.getTruncated());
        assertEquals("00002012", r.getDecodingStopped(0).getAddress());
        assertEquals("Unable to resolve constructor", r.getDecodingStopped(0).getReason());
        Instruction row = r.getInstructions(0);
        assertEquals("bsr ADDR", row.getMaskedRepresentation());
        assertEquals(2, row.getRawBytes().size());
        assertTrue(row.getOperands(0).getFlowTarget());

        FlowBodyReply held = stub.getFlowBody(FlowBodyRequest.newBuilder().setAddress("00001000").build());
        assertTrue(held.getSuccess());
        assertEquals("00001000", held.getHeldBy());
        assertEquals(0, held.getInstructionsCount());
    }

    @Test
    void getDataAt_maps_data_item() {
        DataReply r = stub.getDataAt(DataAtRequest.newBuilder().setAddress("0x3000").build());
        assertTrue(r.getData().getDefined());
        assertEquals("float", r.getData().getDataType());
        assertEquals(4, r.getData().getLength());
        assertEquals("1.5", r.getData().getValue());
    }

    @Test
    void getDataAt_passes_a_type_to_read_as_on_to_the_engine() {
        DataReply r = stub.getDataAt(DataAtRequest.newBuilder().setAddress("0x3000").setDataType("dword").build());
        assertEquals("dword", r.getData().getDataType());
        assertFalse(r.getData().getDefined());
    }

    @Test
    void getFunction_maps_detail() {
        FunctionDetailReply r = stub.getFunction(FunctionRequest.newBuilder().setAddress("0x1000").build());
        FunctionDetail f = r.getFunction();
        assertEquals("int fn1(int p)", f.getSignature());
        assertEquals("__stdcall", f.getCallingConvention());
        assertEquals("p", f.getParameters(0).getName());
        assertEquals("r4:4", f.getParameters(0).getStorage());
        assertEquals("x", f.getLocalVariables(0).getName());
        assertEquals("caller_a", f.getCallers(0));
    }

    @Test
    void getInstructionDetail_maps_operands_and_pcode() {
        InstructionDetailReply r = stub.getInstructionDetail(
                InstructionDetailRequest.newBuilder().setAddress("0x1000").build());
        InstructionDetail d = r.getInstruction();
        assertArrayEquals(new byte[] {(byte) 0xAB, (byte) 0xCD}, d.getRawBytes().toByteArray());
        assertEquals(2, d.getOperandsCount());
        assertTrue(d.getOperands(1).getHasScalar());
        assertEquals(16L, d.getOperands(1).getScalar());
        assertEquals("COPY", d.getPcode(0).getMnemonic());
        assertEquals(1, d.getPcode(0).getInputsCount());
    }

    @Test
    void readBytes_maps_bytes() {
        ReadBytesReply r = stub.readBytes(ReadBytesRequest.newBuilder().setAddress("0x1000").setLength(2).build());
        assertArrayEquals(new byte[] {(byte) 0xDE, (byte) 0xAD}, r.getData().toByteArray());
        assertEquals("00001002", r.getNextAddress());
    }

    @Test
    void setComment_passes_the_type_through_and_reports_what_it_replaced() {
        MarkupAckReply r = stub.setComment(SetCommentRequest.newBuilder()
                .setAddress("0x1000").setType("EOL").setComment("x").build());
        assertTrue(r.getSuccess());
        assertEquals("EOL", r.getError()); // FakeEngine echoes the received type
        // The prior value only exists in this reply: read it back afterwards and it is the new one.
        assertEquals("the comment that was here", r.getReplaced());
    }

    @Test
    void saveProgram_succeeds() {
        SaveProgramReply r = stub.saveProgram(SaveProgramRequest.newBuilder().build());
        assertTrue(r.getSuccess());
    }

    @Test
    void closeProgram_succeeds() {
        AckReply r = stub.closeProgram(CloseProgramRequest.newBuilder().build());
        assertTrue(r.getSuccess());
    }

    @Test
    void listLanguages_maps_descriptors() {
        ListLanguagesReply r = stub.listLanguages(ListLanguagesRequest.newBuilder().build());
        assertTrue(r.getSuccess());
        assertEquals(1, r.getLanguagesCount());
        LanguageDescriptor l = r.getLanguages(0);
        assertEquals("SuperH:BE:32:SH-2A", l.getId());
        assertEquals("SuperH", l.getProcessor());
        assertEquals(32, l.getSize());
        assertEquals(0, l.getNotDecodedCount());
    }

    @Test
    void listLanguages_asks_for_the_comparison_and_carries_each_gap() {
        ListLanguagesReply r = stub.listLanguages(ListLanguagesRequest.newBuilder().setCompareVariants(true).build());

        var gap = r.getLanguages(0).getNotDecoded(0);
        assertEquals("SuperH:BE:32:SH-2B", gap.getLanguageId());
        assertEquals(6436, gap.getEncodings());
        assertEquals(List.of("fabs", "fadd"), gap.getMnemonicsList());
    }

    @Test
    void defineFunction_maps_the_function_and_what_it_was_carved_from() {
        DefineFunctionReply r = stub.defineFunction(
                DefineFunctionRequest.newBuilder().setAddress("0x2040").setName("Named").build());
        assertTrue(r.getSuccess());
        assertEquals("", r.getRefusal());
        assertEquals("00002040", r.getEntry());
        assertEquals("Named", r.getName());
        assertEquals("00002045", r.getBody(0).getEnd());
        assertEquals(3, r.getInstructionCount());
        assertEquals("00002000", r.getCarvedFrom());
    }

    @Test
    void defineFunction_says_when_the_low_bit_named_the_instruction_set() {
        assertTrue(stub.defineFunction(DefineFunctionRequest.newBuilder().setAddress("00002041").build()).getInstructionSetBit());
        assertFalse(stub.defineFunction(DefineFunctionRequest.newBuilder().setAddress("00002040").build()).getInstructionSetBit());
    }

    @Test
    void defineFunction_names_each_function_made_with_it_in_the_engines_order() {
        DefineFunctionReply r = stub.defineFunction(DefineFunctionRequest.newBuilder().setAddress("0x2040").build());
        assertEquals(2, r.getAlsoMadeCount());
        assertEquals("00002080", r.getAlsoMade(0).getEntry());
        assertEquals("thunk_FUN_00002090", r.getAlsoMade(0).getName());
        assertTrue(r.getAlsoMade(0).getInstructionSetBit());
        assertEquals("00002090", r.getAlsoMade(1).getEntry());
        assertFalse(r.getAlsoMade(1).getInstructionSetBit());
    }

    @Test
    void defineStruct_passes_the_definition_and_maps_the_refusal_and_a_row_per_type() {
        DefineStructReply refused = stub.defineStruct(DefineStructRequest.newBuilder()
                .setName("Rec")
                .addFields(StructFieldSpec.newBuilder().setOffset(4).setType("short").setName("c"))
                .setSize(6)
                .setCheckOnly(true)
                .build());
        assertEquals("Rec|[StructFieldSpec[offset=4, type=short, name=c]]|6||[]|false|true", engine.structAsked);
        assertTrue(refused.getSuccess());
        assertEquals("differs", refused.getRefusal());
        assertEquals("a type of that name stands with another layout", refused.getReason());
        assertFalse(refused.getChanged());
        assertEquals("differs", refused.getDefinedTypes(0).getOutcome());
        assertEquals("Structure of 4 bytes: 0 int a", refused.getDefinedTypes(0).getStood());

        DefineStructReply made = stub.defineStruct(
                DefineStructRequest.newBuilder().setCSource("struct Rec { short a; };").addKeepStanding("/Rec").setReplace(true).build());
        assertEquals("|[]|0|struct Rec { short a; };|[/Rec]|true|false", engine.structAsked);
        assertEquals("", made.getRefusal());
        assertTrue(made.getChanged());
        assertEquals(2, made.getDefinedTypesCount());
        DefinedType alias = made.getDefinedTypes(1);
        assertEquals("RecT", alias.getName());
        assertEquals("/RecT", alias.getPath());
        assertEquals("TypeDef", alias.getKind());
        assertEquals(6, alias.getSize());
        assertEquals("created", alias.getOutcome());
        assertEquals("", alias.getStood());
    }

    @Test
    void definePointedFunctions_passes_its_request_and_maps_a_row_per_pointer() {
        DefinePointedFunctionsReply r = stub.definePointedFunctions(
                DefinePointedFunctionsRequest.newBuilder().setAddress("00001000").setCount(2).build());
        assertTrue(r.getSuccess());
        assertEquals(2, engine.pointedCount);
        assertTrue(r.getChanged());
        assertEquals(2, r.getPointersCount());
        SeedOutcome made = r.getPointers(0);
        assertEquals("pointer", made.getKind());
        assertEquals("00001000", made.getAddress());
        assertEquals("created", made.getOutcome());
        assertEquals("FUN_00002040", made.getName());
        assertEquals("00002000", made.getCarvedFrom());
        assertEquals("00002040", made.getTarget());
        assertTrue(made.getInstructionSetBit());
        assertEquals(1, made.getAlsoMadeCount());
        assertEquals("00002090", made.getAlsoMade(0).getEntry());
        assertEquals("FUN_00002090", made.getAlsoMade(0).getName());
        assertTrue(made.getAlsoMade(0).getInstructionSetBit());
        SeedOutcome unused = r.getPointers(1);
        assertEquals("failed", unused.getOutcome());
        assertEquals("null_pointer", unused.getReason());
        assertFalse(unused.getInstructionSetBit());
    }

    @Test
    void defineFunction_maps_where_decoding_stopped() {
        DefineFunctionReply r = stub.defineFunction(DefineFunctionRequest.newBuilder().setAddress("0x2040").build());
        assertEquals(1, r.getDecodingStoppedCount());
        assertEquals("00002046", r.getDecodingStopped(0).getAddress());
        assertEquals("Unable to resolve constructor at 00002046 (flow from 00002044)", r.getDecodingStopped(0).getReason());
    }

    @Test
    void analyze_maps_the_range_the_analyzers_and_the_counts_either_side() {
        AnalyzeReply r = stub.analyze(AnalyzeRequest.newBuilder()
                .putAnalyzerOptions("Aggressive Instruction Finder", true)
                .setStart("0x2000")
                .setEnd("0x20ff")
                .build());
        assertTrue(r.getSuccess());
        assertEquals("0x2000..0x20ff", engine.lastAnalyzeRange);
        assertEquals("Aggressive Instruction Finder", r.getAnalyzers(0).getName());
        assertTrue(r.getAnalyzers(0).getEnabled());
        assertEquals("set", r.getAnalyzers(0).getStatus());
        assertEquals(3, r.getFunctionsBefore());
        assertEquals(5, r.getFunctionsAfter());
        assertEquals(40L, r.getInstructionsBefore());
        assertEquals(52L, r.getInstructionsAfter());
        assertEquals(1234L, r.getElapsedMs());
    }

    @Test
    void findBytes_maps_matches_and_what_was_searched() {
        FindBytesReply r = stub.findBytes(FindBytesRequest.newBuilder()
                .setPattern(com.google.protobuf.ByteString.copyFrom(new byte[] {1, 2}))
                .setAlignment(4)
                .setRuns(true)
                .build());
        assertTrue(r.getSuccess());
        assertEquals(4, engine.findBytesAlignment);
        assertTrue(engine.findBytesRuns);
        assertEquals(29L, r.getMatches(0).getRunCount());
        assertEquals("00001020", r.getMatches(0).getRunLast());
        assertEquals("main", r.getMatches(0).getFunctionName());
        assertEquals(com.google.protobuf.ByteString.copyFrom(new byte[] {1, (byte) 0xAB}), r.getMatches(0).getBytes());
        assertEquals("00001010", r.getNextStart());
        assertEquals(16L, r.getSearchedBytes());
        assertEquals(".text", r.getSearchedBlocks(0).getName());
        assertEquals(".bss", r.getSkippedUninitialized(0).getName());
        assertEquals(".comment", r.getSkippedNotLoaded(0).getName());
        assertEquals("view", r.getSkippedMapped(0).getName());
    }

    @Test
    void listMemoryBlocks_maps_block_range_and_permissions() {
        ListMemoryBlocksReply r = stub.listMemoryBlocks(ListMemoryBlocksRequest.newBuilder().build());
        assertTrue(r.getSuccess());
        assertEquals(1, r.getBlocksCount());
        MemoryBlockInfo b = r.getBlocks(0);
        assertEquals(".text", b.getName());
        assertEquals("00001000", b.getStart());
        assertEquals("00001fff", b.getEnd());
        assertEquals(4096L, b.getSize());
        assertTrue(b.getInitialized());
        assertTrue(b.getRead());
        assertFalse(b.getWrite());
        assertTrue(b.getExecute());
        assertTrue(b.getVolatile());
    }

    @Test
    void openProgram_passes_the_hash_it_picks_a_program_by_and_maps_the_path_it_opened() {
        OpenProgramReply r = stub.openProgram(OpenProgramRequest.newBuilder()
                .setProjectPath("/work/prog.gpr").setProgramSha256("cd".repeat(32)).build());

        assertEquals("cd".repeat(32), engine.openProgramSha256);
        assertEquals("/older/prog.bin", r.getPathInProject());
        assertEquals(1, r.getDisplacedBlocksCount());
        assertEquals("STM0", r.getDisplacedBlocks(0).getName());
        assertEquals("70000000", r.getDisplacedBlocks(0).getAddress());
        assertEquals("f0000000", r.getDisplacedBlocks(0).getDefinedAddress());
        assertEquals(1, r.getDisplacedEntryPointsCount());
        assertEquals("Reset", r.getDisplacedEntryPoints(0).getLabel());
        assertEquals("00010000", r.getDisplacedEntryPoints(0).getAddress());
        assertEquals("00000000", r.getDisplacedEntryPoints(0).getDefinedAddress());
        assertEquals("/created.bin", stub.createProject(CreateProjectRequest.getDefaultInstance()).getPathInProject());
    }

    @Test
    void listProjectPrograms_passes_the_path_and_maps_each_program() {
        ListProjectProgramsReply r = stub.listProjectPrograms(
                ListProjectProgramsRequest.newBuilder().setProjectPath("/work/prog.gpr").build());

        assertEquals("/work/prog.gpr", engine.listedProject);
        assertTrue(r.getSuccess());
        assertEquals(2, r.getProgramsCount());
        assertEquals("tool.exe", r.getPrograms(0).getName());
        assertEquals("/tool.exe", r.getPrograms(0).getPath());
        assertEquals("x86:LE:32:default", r.getPrograms(0).getLanguageId());
        assertEquals("ab".repeat(32), r.getPrograms(0).getSha256());
        assertEquals("/older/tool.exe", r.getPrograms(1).getPath());
    }

    @Test
    void findStrings_maps_text_and_xrefs() {
        FindStringsReply r = stub.findStrings(FindStringsRequest.newBuilder().setSubstring("config").build());
        assertTrue(r.getSuccess());
        assertEquals(1, r.getStringsCount());
        FoundStringInfo s = r.getStrings(0);
        assertEquals("00002000", s.getAddress());
        assertEquals("config.ini", s.getText());
        assertFalse(s.getIsUnicode());
        assertEquals(1, s.getXrefFromCount());
        assertEquals("00001500", s.getXrefFrom(0));
        assertEquals("US-ASCII", s.getCharset());
        assertEquals(11, s.getLength());
        // The flag that tells a survey its result was capped — the one thing here that is silent if dropped.
        assertTrue(r.getTruncated());
    }

    // Both read as zero and empty when dropped, which is the answer for a program where Ghidra defined no string.
    @Test
    void findStrings_maps_what_was_searched() {
        FindStringsReply r = stub.findStrings(FindStringsRequest.newBuilder().setSubstring("config").build());
        assertEquals(7L, r.getSearchedStrings());
        assertEquals(1, r.getBlocksWithoutStringsCount());
        assertEquals(".rsrc", r.getBlocksWithoutStrings(0).getName());
        assertEquals("00005000", r.getBlocksWithoutStrings(0).getStart());
        assertEquals(512L, r.getBlocksWithoutStrings(0).getSize());
    }

    @Test
    void createProject_passes_the_raw_placement_to_the_engine() {
        // A headerless image is unopenable without these two, and they are easy to add to the proto and
        // then forget to read in the mapping — where the failure is silent: the import succeeds, at the
        // wrong address, with nothing disassembled.
        stub.createProject(CreateProjectRequest.newBuilder()
                .setBinaryPath("kernel.bin")
                .setProjectLocation("/tmp")
                .setProjectName("prog")
                .setLanguageId("SuperH:BE:32:SH-2")
                .setBaseAddress("0xABCD0000")
                .setEntryPoint("0xABCD0100")
                .build());
        assertEquals("0xABCD0000", engine.createProjectPlan.baseAddress());
        assertEquals("0xABCD0100", engine.createProjectPlan.entryPoint());
    }

    @Test
    void flowGaps_passes_its_addresses_and_says_each_count_under_its_own_name() {
        var reply = stub.getFlowGaps(FlowGapsRequest.newBuilder().addAddresses("1000").addAddresses("2000").build());

        assertEquals(1, reply.getUnresolvedComputedJumps());
        assertEquals(2, reply.getUnresolvedCallSites());
        assertEquals(3, reply.getUnattributedCallRefs());
        assertEquals(4, reply.getUndecodableFlowTargets());
        assertEquals(List.of("00001000", "00001010"), reply.getUndecodableFlowSamplesList());
        assertEquals("SuperH:BE:32:SH-2A", reply.getDecodedByVariants(0).getLanguageId());
        assertEquals(3, reply.getDecodedByVariants(0).getFlowTargets());
    }

    @Test
    void flowGaps_passes_the_languages_named_and_says_each_new_count_and_sample_under_its_own_name() {
        var reply = stub.getFlowGaps(FlowGapsRequest.newBuilder().addLanguageIds("SuperH4:BE:32:default").build());

        assertEquals("SuperH4:BE:32:default", reply.getDecodedByVariants(1).getLanguageId());
        assertEquals(List.of("00003000"), reply.getUnresolvedComputedJumpSamplesList());
        assertEquals(List.of("00003010"), reply.getUnresolvedCallSiteSamplesList());
        assertEquals(5, reply.getUndecodableFillTargets());
        assertEquals("TMode", reply.getDecodedUnderContext(0).getField());
        assertEquals(1, reply.getDecodedUnderContext(0).getValue());
        assertEquals(6, reply.getDecodedUnderContext(0).getFlowTargets());
        assertEquals(7, reply.getFlowsIntoInstructions());
        assertEquals(List.of("00001021"), reply.getFlowsIntoInstructionSamplesList());
        assertEquals(8, reply.getMisalignedInstructions());
        assertEquals(List.of("00002001"), reply.getMisalignedInstructionSamplesList());
        assertEquals(2, reply.getInstructionAlignment());
        assertEquals(9, reply.getCallsIntoNoFunction());
        assertEquals(List.of("00002012"), reply.getCallsIntoNoFunctionSamplesList());
        assertEquals(10, reply.getContextTriedTargets());
        assertEquals(11, reply.getInstructionsOutsideFunctions());
        assertEquals(12, reply.getRunsOutsideFunctions());
        assertEquals(List.of("00002020", "00002040"), reply.getRunsOutsideFunctionsSamplesList());
    }

    @Test
    void listFlowGapSites_passes_its_kinds_range_and_limit_and_carries_each_row_and_the_next_start() {
        var reply = stub.listFlowGapSites(FlowGapSitesRequest.newBuilder()
                .addKinds("unresolved_computed_jump").addKinds("call_into_no_function")
                .setStart("2000").setEnd("20ff").setLimit(7).build());

        var site = reply.getSites(0);
        assertEquals("unresolved_computed_jump+call_into_no_function", site.getKind());
        assertEquals("2000", site.getAddress());
        assertEquals("00002000", site.getFunctionEntry());
        assertEquals("FUN_00002000", site.getFunctionName());
        assertEquals("20ff", site.getTarget());
        assertEquals("00002080", site.getTargetFunctionEntry());
        assertEquals("FUN_00002080", site.getTargetFunctionName());
        assertEquals("next:7", reply.getNextStart());
    }

    @Test
    void findUndefinedCode_passes_its_range_floor_and_limit_and_carries_each_run_the_total_and_where_it_stopped() {
        var reply = stub.findUndefinedCode(UndefinedCodeRequest.newBuilder()
                .setStart("2300").setEnd("23ff").setMinInstructions(4).setLimit(7).setCountAll(true).build());

        var run = reply.getRuns(0);
        assertEquals("2300", run.getAddress());
        assertEquals(4, run.getLength());
        assertEquals(7, run.getInstructions());
        assertEquals("return:23ff", run.getEndsWith());
        assertEquals("00002320", reply.getNextStart());
        assertEquals(3, reply.getTotal());
        assertFalse(reply.getComplete());
        assertEquals("counted:true", reply.getStoppedAt());
    }

    @Test
    void getInstructionCensus_passes_every_field_asked_and_carries_each_count_and_row_under_its_own_name() {
        var reply = stub.getInstructionCensus(InstructionCensusRequest.newBuilder()
                .setStart("2000").setEnd("2fff").setLanguageId("SuperH:BE:32:SH-2A").setWalk("bytes").setValueBits(12).setLimit(9).build());

        assertEquals("SuperH:BE:32:SH-2A", reply.getLanguageId());
        assertEquals("bytes", reply.getWalk());
        assertEquals(List.of(2L, 100L, 200L, 3L, 4L, 5L, 6L, 7L), List.of((long) reply.getAlignment(), reply.getInstructions(),
                reply.getInstructionBytes(), reply.getUndecodableBytes(), reply.getFillBytes(), reply.getDataBytes(),
                reply.getMisalignedInstructions(), (long) reply.getMnemonicsTotal()));
        assertEquals("2000", reply.getMnemonics(0).getMnemonic());
        assertEquals(12, reply.getMnemonics(0).getCount());
        assertEquals(List.of(8L, 9L), List.of(reply.getVariantOnlyInstructions(), (long) reply.getVariantOnlyMnemonics()));
        assertEquals("2fff", reply.getVariantOnly(0).getMnemonic());
        assertEquals(9, reply.getVariantOnly(0).getCount());
        assertEquals(List.of("00002100", "00002180"), reply.getVariantOnly(0).getSamplesList());
        assertEquals(List.of(10L, 11L, 12L), List.of(reply.getLoads(), reply.getLoadsWithoutValue(), (long) reply.getValueRangesTotal()));
        var range = reply.getValueRanges(0);
        assertEquals(List.of(0xFFFF0000L, 0xFFFFFFFFL, 13L), List.of(range.getStart(), range.getEnd(), range.getLoads()));
        var load = range.getSamples(0);
        assertEquals("00002000", load.getAddress());
        assertEquals("0000200c", load.getReadAddress());
        assertEquals(0xFFFF8000L, load.getValue());
        assertEquals(4, load.getSize());
        assertEquals("00003000", reply.getNextStart());
    }

    @Test
    void runScript_carries_what_the_change_events_said() {
        var reply = stub.runScript(RunScriptRequest.newBuilder().setScriptPath("any.java").build());

        assertEquals(1, reply.getEffects().getCountsOrThrow("SYMBOL_RENAMED"));
        assertEquals("new", reply.getEffects().getRows(0).getNewValue());
        assertEquals(false, reply.getEffects().getComplete());
        assertEquals(2, reply.getEffects().getRowsDropped());
    }

    @Test
    void runScript_that_threw_carries_what_it_printed_and_where_it_threw() {
        var reply = stub.runScript(RunScriptRequest.newBuilder().setScriptPath("throws.java").build());

        assertEquals(false, reply.getSuccess());
        assertEquals("printed before the throw", reply.getStdout());
        assertEquals("warned before the throw", reply.getStderr());
        assertTrue(reply.getStack().contains("Throws.helper(Throws.java:7)"), reply.getStack());
    }

    @Test
    void createProject_passes_the_plan_to_the_engine_and_the_report_back() {
        var reply = stub.createProject(CreateProjectRequest.newBuilder()
                .setBinaryPath("image.bin")
                .setProjectLocation("/tmp")
                .setProjectName("prog")
                .addMemoryPlan(MemoryRange.newBuilder().setName("code").setStart("1000").setSize(16).setPermissions("rx"))
                .addMemoryPlan(MemoryRange.newBuilder().setName("copy").setStart("8000").setSize(16).setFileOffset(0).setPermissions("r"))
                .addMemoryPlan(MemoryRange.newBuilder().setName("io").setStart("f000").setSize(16).setPermissions("rw").setVolatile(true))
                .putAnalyzerOptions("Toy Analyzer", false)
                .addCodeSeeds("1040")
                .addFunctionSeeds(FunctionSeed.newBuilder().setAddress("1020").setName("named"))
                .addPointerTables(PointerTable.newBuilder().setAddress("0").setCount(9))
                .addContext(ContextValue.newBuilder().setRegister("vle").setValue(1))
                .addContext(ContextValue.newBuilder().setRegister("TMode").setValue(0).setStart("1000").setEnd("100f"))
                .build());

        var plan = engine.createProjectPlan;
        assertEquals("rx", plan.memoryPlan().get(0).permissions());
        // Offset 0 is an offset, and absent is none, which only presence on the wire can tell apart.
        assertEquals(null, plan.memoryPlan().get(0).fileOffset());
        assertEquals(0L, plan.memoryPlan().get(1).fileOffset());
        assertFalse(plan.memoryPlan().get(1).isVolatile());
        assertTrue(plan.memoryPlan().get(2).isVolatile());
        assertEquals(false, plan.analyzerOptions().get("Toy Analyzer"));
        assertEquals("1040", plan.codeSeeds().get(0));
        assertEquals("named", plan.functionSeeds().get(0).name());
        assertEquals(List.of("0", 9), List.of(plan.pointerTables().get(0).address(), plan.pointerTables().get(0).count()));
        assertEquals(
                List.of(stated("vle", 1, "", ""), stated("TMode", 0, "1000", "100f")),
                plan.context());

        assertEquals(40L, reply.getInstructionCount());
        assertEquals("a warning", reply.getImportReport().getWarnings(0));
        assertEquals("set", reply.getImportReport().getAnalyzers(0).getStatus());
        assertEquals("unaligned", reply.getImportReport().getSeeds(0).getReason());
        var pointer = reply.getImportReport().getSeeds(1);
        assertEquals(List.of("pointer", "00000004", "00002100", "undecodable"),
                List.of(pointer.getKind(), pointer.getAddress(), pointer.getTarget(), pointer.getReason()));
    }

    @Test
    void both_ways_of_opening_a_program_report_its_compiler_spec() {
        assertEquals("toycc", stub.openProgram(OpenProgramRequest.getDefaultInstance()).getCompilerSpec());
        assertEquals("toycc", stub.createProject(CreateProjectRequest.getDefaultInstance()).getCompilerSpec());
    }

    @Test
    void applyDataType_reports_what_it_resolved_and_what_it_displaced() {
        ApplyDataTypeReply r = stub.applyDataType(
                ApplyDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("Header").build());
        assertEquals("undefined4", r.getReplaced());
        assertEquals("/MyStructs/Header", r.getResolved());
        assertEquals("instruction", r.getDisplaced());
    }

    @Test
    void previewDataType_reports_what_a_write_would_take() {
        PreviewDataTypeReply r = stub.previewDataType(
                PreviewDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("Header").build());
        assertEquals("undefined4", r.getReplaced());
        assertEquals("instruction", r.getDisplaced());
        assertEquals("00003002", r.getFirstInstruction());
        assertFalse(r.getUnknownType());
        assertFalse(r.hasHeldShort());
        assertEquals(
                List.of(TakenData.newBuilder().setAddress("00003000").setDataType("undefined4").setLength(4).build(),
                        TakenData.newBuilder().setAddress("00003004").setDataType("Hold[2]").setLength(24).addMadeOf("/Hold").addMadeOf("/Rec").build()),
                r.getTakenList());
    }

    @Test
    void a_preview_refused_for_data_held_short_names_that_data() {
        PreviewDataTypeReply r = stub.previewDataType(
                PreviewDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("held").build());

        assertFalse(r.getSuccess());
        assertEquals(TakenData.newBuilder().setAddress("00002ff8").setDataType("Rec").setLength(8).addMadeOf("/Rec").build(), r.getHeldShort());
        assertEquals(0, r.getTakenCount());
    }

    /** A pass begun as a client begins one: the stream open, its one reply read. */
    private static final class HeldPass implements StreamObserver<BeginPassReply> {
        final List<BeginPassReply> replies = new ArrayList<>();
        boolean completed;
        Throwable failed;

        @Override
        public void onNext(BeginPassReply reply) {
            replies.add(reply);
        }

        @Override
        public void onError(Throwable t) {
            failed = t;
        }

        @Override
        public void onCompleted() {
            completed = true;
        }
    }

    private HeldPass begin(Context.CancellableContext caller) {
        HeldPass held = new HeldPass();
        caller.run(() -> GhidraSharpServiceGrpc.newStub(channel).beginPass(BeginPassRequest.getDefaultInstance(), held));
        return held;
    }

    private GhidraSharpServiceGrpc.GhidraSharpServiceBlockingStub inPass(String pass) {
        Metadata headers = new Metadata();
        headers.put(Metadata.Key.of("ghidrasharp-pass", Metadata.ASCII_STRING_MARSHALLER), pass);
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers));
    }

    @Test
    void beginPass_holds_the_stream_and_a_cancel_rolls_the_pass_back() {
        Context.CancellableContext caller = Context.current().withCancellation();

        HeldPass held = begin(caller);

        assertEquals(1, held.replies.size());
        assertTrue(held.replies.get(0).getSuccess());
        assertFalse(held.replies.get(0).getPass().isEmpty());
        assertFalse(held.completed);
        assertEquals(List.of("begin"), engine.passes);

        caller.cancel(null);

        assertEquals(List.of("begin", "roll back"), engine.passes);
        // And the turn is anyone's again: a call of no pass is answered, where it would wait for ever.
        assertTrue(assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> stub.previewDataType(PreviewDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("Header").build())).getSuccess());
    }

    @Test
    void endPass_passes_the_id_and_keep() {
        for (boolean keep : new boolean[] {true, false}) {
            engine.passes.clear();
            HeldPass held = begin(Context.current().withCancellation());
            String pass = held.replies.get(0).getPass();

            endedAlready("another");
            assertEquals(List.of("begin"), engine.passes);

            assertTrue(stub.endPass(EndPassRequest.newBuilder().setPass(pass).setKeep(keep).build()).getSuccess());
            assertEquals(List.of("begin", keep ? "keep" : "roll back"), engine.passes);
            assertTrue(held.completed);

            // Ended once: the same again reaches no engine.
            endedAlready(pass);
            assertEquals(2, engine.passes.size());
        }
    }

    private void endedAlready(String pass) {
        var refused = assertThrows(io.grpc.StatusRuntimeException.class,
                () -> stub.endPass(EndPassRequest.newBuilder().setPass(pass).setKeep(true).build()));
        assertEquals(io.grpc.Status.Code.FAILED_PRECONDITION, refused.getStatus().getCode());
    }

    @Test
    void a_begin_the_engine_refuses_says_why_and_leaves_no_pass() {
        engine.beginFails = "no program open; call OpenProgram first";

        HeldPass held = begin(Context.current().withCancellation());

        assertEquals("no program open; call OpenProgram first", held.replies.get(0).getError());
        assertTrue(held.completed);
        engine.beginFails = null;
        assertTrue(assertTimeoutPreemptively(Duration.ofSeconds(10), () -> begin(Context.current().withCancellation())).replies.get(0).getSuccess());
    }

    @Test
    void a_call_that_carries_a_pass_that_has_ended_is_refused_and_does_not_run() {
        HeldPass held = begin(Context.current().withCancellation());
        String pass = held.replies.get(0).getPass();
        assertTrue(inPass(pass).setComment(SetCommentRequest.newBuilder().setAddress("0x1000").setComment("in it").build()).getSuccess());
        stub.endPass(EndPassRequest.newBuilder().setPass(pass).build());

        var late = assertThrows(io.grpc.StatusRuntimeException.class,
                () -> inPass(pass).setComment(SetCommentRequest.newBuilder().setAddress("0x1000").setComment("late").build()));
        assertEquals(io.grpc.Status.Code.FAILED_PRECONDITION, late.getStatus().getCode());
        var sweep = assertThrows(io.grpc.StatusRuntimeException.class,
                () -> inPass(pass).decompileFunctions(DecompileFunctionsRequest.newBuilder().setAll(true).build()).hasNext());
        assertEquals(io.grpc.Status.Code.FAILED_PRECONDITION, sweep.getStatus().getCode());
    }

    @Test
    void a_type_no_name_resolves_is_told_apart_from_the_other_refusals() {
        ApplyDataTypeReply applied = stub.applyDataType(
                ApplyDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("missing").build());
        PreviewDataTypeReply previewed = stub.previewDataType(
                PreviewDataTypeRequest.newBuilder().setAddress("0x3000").setDataType("missing").build());
        assertFalse(applied.getSuccess());
        assertTrue(applied.getUnknownType());
        assertFalse(previewed.getSuccess());
        assertTrue(previewed.getUnknownType());
    }
}
