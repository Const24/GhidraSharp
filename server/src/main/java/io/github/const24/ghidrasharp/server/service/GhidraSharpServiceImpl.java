package io.github.const24.ghidrasharp.server.service;

import io.github.const24.ghidrasharp.proto.AddressRange;
import io.github.const24.ghidrasharp.proto.BlockExtent;
import io.github.const24.ghidrasharp.proto.ByteMatch;
import io.github.const24.ghidrasharp.proto.DecodingStop;
import io.github.const24.ghidrasharp.proto.DefineFunctionReply;
import io.github.const24.ghidrasharp.proto.CreateLabelRequest;
import io.github.const24.ghidrasharp.proto.DefineFunctionRequest;
import io.github.const24.ghidrasharp.proto.DefinePointedFunctionsReply;
import io.github.const24.ghidrasharp.proto.DefinePointedFunctionsRequest;
import io.github.const24.ghidrasharp.proto.DefineStructReply;
import io.github.const24.ghidrasharp.proto.DefineStructRequest;
import io.github.const24.ghidrasharp.proto.DefinedType;
import io.github.const24.ghidrasharp.proto.StructFieldSpec;
import io.github.const24.ghidrasharp.proto.FindBytesReply;
import io.github.const24.ghidrasharp.proto.FindBytesRequest;
import io.github.const24.ghidrasharp.proto.FindValuesReply;
import io.github.const24.ghidrasharp.proto.FindValuesRequest;
import io.github.const24.ghidrasharp.proto.ListDataItemsReply;
import io.github.const24.ghidrasharp.proto.ListDataItemsRequest;
import io.github.const24.ghidrasharp.proto.AddressComments;
import io.github.const24.ghidrasharp.proto.ListCommentsReply;
import io.github.const24.ghidrasharp.proto.ListCommentsRequest;
import io.github.const24.ghidrasharp.proto.ListReferencesReply;
import io.github.const24.ghidrasharp.proto.ListReferencesRequest;
import io.github.const24.ghidrasharp.proto.ValueMatch;
import io.github.const24.ghidrasharp.proto.ValueReferrer;
import io.github.const24.ghidrasharp.proto.DecompileFunctionsRequest;
import io.github.const24.ghidrasharp.proto.DescribeAddressReply;
import io.github.const24.ghidrasharp.proto.DescribeAddressRequest;
import io.github.const24.ghidrasharp.proto.DecompileReply;
import io.github.const24.ghidrasharp.proto.DecompileRequest;
import io.github.const24.ghidrasharp.proto.DecodeInstructionsReply;
import io.github.const24.ghidrasharp.proto.DecodeInstructionsRequest;
import io.github.const24.ghidrasharp.proto.FlowBodyReply;
import io.github.const24.ghidrasharp.proto.FlowBodyRequest;
import io.github.const24.ghidrasharp.proto.DecodedInstruction;
import io.github.const24.ghidrasharp.proto.FunctionInfo;
import io.github.const24.ghidrasharp.proto.GhidraSharpServiceGrpc;
import io.github.const24.ghidrasharp.proto.ListFunctionsReply;
import io.github.const24.ghidrasharp.proto.ListFunctionsRequest;
import io.github.const24.ghidrasharp.proto.OpenProgramReply;
import io.github.const24.ghidrasharp.proto.PlacedEntry;
import io.github.const24.ghidrasharp.proto.ScriptEffects;
import io.github.const24.ghidrasharp.proto.ScriptEffectRow;
import io.github.const24.ghidrasharp.proto.CensusLoad;
import io.github.const24.ghidrasharp.proto.CensusMnemonic;
import io.github.const24.ghidrasharp.proto.CensusValueRange;
import io.github.const24.ghidrasharp.proto.ContextDecodes;
import io.github.const24.ghidrasharp.proto.InstructionCensusReply;
import io.github.const24.ghidrasharp.proto.InstructionCensusRequest;
import io.github.const24.ghidrasharp.proto.UndefinedCodeReply;
import io.github.const24.ghidrasharp.proto.UndefinedCodeRequest;
import io.github.const24.ghidrasharp.proto.UndefinedCodeRun;
import io.github.const24.ghidrasharp.proto.FlowGapSite;
import io.github.const24.ghidrasharp.proto.FlowGapSitesReply;
import io.github.const24.ghidrasharp.proto.FlowGapSitesRequest;
import io.github.const24.ghidrasharp.proto.FlowGapsRequest;
import io.github.const24.ghidrasharp.proto.FlowGapsReply;
import io.github.const24.ghidrasharp.proto.CallArgument;
import io.github.const24.ghidrasharp.proto.CallArgumentsReply;
import io.github.const24.ghidrasharp.proto.CallArgumentsRequest;
import io.github.const24.ghidrasharp.proto.FieldAccessFailure;
import io.github.const24.ghidrasharp.proto.FieldAccessReply;
import io.github.const24.ghidrasharp.proto.FieldAccessRequest;
import io.github.const24.ghidrasharp.proto.FieldAccessRow;
import io.github.const24.ghidrasharp.proto.CallSite;
import io.github.const24.ghidrasharp.proto.ImportReport;
import io.github.const24.ghidrasharp.proto.AnalyzeReply;
import io.github.const24.ghidrasharp.proto.AnalyzeRequest;
import io.github.const24.ghidrasharp.proto.AnalyzerOutcome;
import io.github.const24.ghidrasharp.proto.MadeFunction;
import io.github.const24.ghidrasharp.proto.SeedOutcome;
import io.github.const24.ghidrasharp.proto.OpenProgramRequest;
import io.github.const24.ghidrasharp.proto.PingReply;
import io.github.const24.ghidrasharp.proto.PingRequest;
import com.google.protobuf.ByteString;
import io.github.const24.ghidrasharp.proto.AckReply;
import io.github.const24.ghidrasharp.proto.ApplyDataTypeReply;
import io.github.const24.ghidrasharp.proto.BeginPassReply;
import io.github.const24.ghidrasharp.proto.BeginPassRequest;
import io.github.const24.ghidrasharp.proto.EndPassReply;
import io.github.const24.ghidrasharp.proto.EndPassRequest;
import io.github.const24.ghidrasharp.proto.PreviewDataTypeReply;
import io.github.const24.ghidrasharp.proto.PreviewDataTypeRequest;
import io.github.const24.ghidrasharp.proto.TakenData;
import io.github.const24.ghidrasharp.proto.ApplyDataTypeRequest;
import io.github.const24.ghidrasharp.proto.MarkupAckReply;
import io.github.const24.ghidrasharp.proto.Bookmark;
import io.github.const24.ghidrasharp.proto.BookmarksReply;
import io.github.const24.ghidrasharp.proto.BookmarksRequest;
import io.github.const24.ghidrasharp.proto.CommentsReply;
import io.github.const24.ghidrasharp.proto.CommentsRequest;
import io.github.const24.ghidrasharp.proto.ContextValue;
import io.github.const24.ghidrasharp.proto.CreateProjectRequest;
import io.github.const24.ghidrasharp.proto.InstructionDetail;
import io.github.const24.ghidrasharp.proto.InstructionDetailReply;
import io.github.const24.ghidrasharp.proto.InstructionDetailRequest;
import io.github.const24.ghidrasharp.proto.Operand;
import io.github.const24.ghidrasharp.proto.PcodeOp;
import io.github.const24.ghidrasharp.proto.SetBookmarkRequest;
import io.github.const24.ghidrasharp.proto.SetCommentRequest;
import io.github.const24.ghidrasharp.proto.DataAtRequest;
import io.github.const24.ghidrasharp.proto.DataItem;
import io.github.const24.ghidrasharp.proto.DataReply;
import io.github.const24.ghidrasharp.proto.DataTypeInfo;
import io.github.const24.ghidrasharp.proto.DataTypeMember;
import io.github.const24.ghidrasharp.proto.DataTypesReply;
import io.github.const24.ghidrasharp.proto.DataTypesRequest;
import io.github.const24.ghidrasharp.proto.EnumConstant;
import io.github.const24.ghidrasharp.proto.ExportInfo;
import io.github.const24.ghidrasharp.proto.GetDataTypeReply;
import io.github.const24.ghidrasharp.proto.GetDataTypeRequest;
import io.github.const24.ghidrasharp.proto.ImportInfo;
import io.github.const24.ghidrasharp.proto.ListExportsReply;
import io.github.const24.ghidrasharp.proto.ListExportsRequest;
import io.github.const24.ghidrasharp.proto.ListImportsReply;
import io.github.const24.ghidrasharp.proto.ListImportsRequest;
import io.github.const24.ghidrasharp.proto.LanguageDescriptor;
import io.github.const24.ghidrasharp.proto.ListLanguagesReply;
import io.github.const24.ghidrasharp.proto.ListLanguagesRequest;
import io.github.const24.ghidrasharp.proto.ListMemoryBlocksReply;
import io.github.const24.ghidrasharp.proto.ListMemoryBlocksRequest;
import io.github.const24.ghidrasharp.proto.ListProjectProgramsReply;
import io.github.const24.ghidrasharp.proto.ListProjectProgramsRequest;
import io.github.const24.ghidrasharp.proto.ProjectProgram;
import io.github.const24.ghidrasharp.proto.VariantDecodes;
import io.github.const24.ghidrasharp.proto.VariantGap;
import io.github.const24.ghidrasharp.proto.MemoryBlockInfo;
import io.github.const24.ghidrasharp.proto.DisplacedBlock;
import io.github.const24.ghidrasharp.proto.DisplacedEntryPoint;
import io.github.const24.ghidrasharp.proto.FindStringsReply;
import io.github.const24.ghidrasharp.proto.FindStringsRequest;
import io.github.const24.ghidrasharp.proto.FoundStringInfo;
import io.github.const24.ghidrasharp.proto.FunctionDetail;
import io.github.const24.ghidrasharp.proto.FunctionDetailReply;
import io.github.const24.ghidrasharp.proto.FunctionRequest;
import io.github.const24.ghidrasharp.proto.GhidraSymbol;
import io.github.const24.ghidrasharp.proto.Instruction;
import io.github.const24.ghidrasharp.proto.InstructionsReply;
import io.github.const24.ghidrasharp.proto.InstructionsRequest;
import io.github.const24.ghidrasharp.proto.ListingOperand;
import io.github.const24.ghidrasharp.proto.ListingStackVariable;
import io.github.const24.ghidrasharp.proto.ListSymbolsReply;
import io.github.const24.ghidrasharp.proto.ListSymbolsRequest;
import io.github.const24.ghidrasharp.proto.Reference;
import io.github.const24.ghidrasharp.proto.ReferencesReply;
import io.github.const24.ghidrasharp.proto.ReferencesRequest;
import io.github.const24.ghidrasharp.proto.ReadBytesReply;
import io.github.const24.ghidrasharp.proto.ReadBytesRequest;
import io.github.const24.ghidrasharp.proto.RunScriptReply;
import io.github.const24.ghidrasharp.proto.RunScriptRequest;
import io.github.const24.ghidrasharp.proto.SaveProgramReply;
import io.github.const24.ghidrasharp.proto.SaveProgramRequest;
import io.github.const24.ghidrasharp.proto.CloseProgramRequest;
import io.github.const24.ghidrasharp.proto.RenameSymbolReply;
import io.github.const24.ghidrasharp.proto.RenameSymbolRequest;
import io.github.const24.ghidrasharp.proto.SymbolsAtRequest;
import io.github.const24.ghidrasharp.proto.Variable;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine;
import io.grpc.ServerInterceptors;
import io.grpc.ServerServiceDefinition;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;

/** Maps the generated gRPC service onto a {@link GhidraEngine}. Wire glue only. */
public final class GhidraSharpServiceImpl extends GhidraSharpServiceGrpc.GhidraSharpServiceImplBase {

    private final GhidraEngine engine;
    private final PassTurn turn;

    // The stream that holds the open pass: set by its begin, and completed by its end on another call's thread.
    private volatile ServerCallStreamObserver<BeginPassReply> passStream;

    private GhidraSharpServiceImpl(GhidraEngine engine, PassTurn turn) {
        this.engine = engine;
        this.turn = turn;
    }

    /** The service as a server carries it, with what no handler can do for itself. */
    public static ServerServiceDefinition definition(GhidraEngine engine) {
        PassTurn turn = new PassTurn();
        return ServerInterceptors.intercept(
                new GhidraSharpServiceImpl(engine, turn), new LinkageFailureInterceptor(), new PassTurnInterceptor(turn));
    }

    @Override
    public void ping(PingRequest request, StreamObserver<PingReply> responseObserver) {
        PingReply reply;
        try {
            reply = PingReply.newBuilder()
                    .setMessage("pong: " + request.getMessage())
                    .setGhidraVersion(engine.ghidraVersion())
                    .setServerVersion(serverVersion())
                    .setScriptRunning(engine.scriptRunning())
                    .setWireRevision(WIRE_REVISION)
                    .build();
        } catch (Exception | LinkageError e) {
            // Ping is first contact, and this is where a misconfigured install shows up: a wrong
            // GHIDRA_INSTALL_DIR throws NoClassDefFoundError out of Ghidra's lazy init. Uncaught, gRPC
            // reports a bare UNKNOWN with no description — the least useful possible first impression.
            responseObserver.onError(io.grpc.Status.INTERNAL
                    .withDescription("Ghidra could not be initialized: " + e)
                    .asRuntimeException());
            return;
        }
        responseObserver.onNext(reply);
        responseObserver.onCompleted();
    }

    @Override
    public void openProgram(OpenProgramRequest request, StreamObserver<OpenProgramReply> responseObserver) {
        GhidraEngine.OpenResult r = engine.open(
                request.getProjectPath(),
                request.getProgramPath(),
                request.getProgramSha256(),
                request.getLanguageId(),
                request.getAnalyze(),
                request.getWritable());

        responseObserver.onNext(toReply(r));
        responseObserver.onCompleted();
    }

    @Override
    public void decompileFunction(DecompileRequest request, StreamObserver<DecompileReply> responseObserver) {
        GhidraEngine.DecompileResult r;
        if (!request.getAsEntry()) {
            r = engine.decompile(request.getAddress(), request.getName(), request.getTimeoutSeconds());
        } else if (request.getAddress().isBlank()) {
            r = GhidraEngine.DecompileResult.failure("as_entry decompiles from an address, and none was given");
        } else {
            r = engine.decompileAsEntry(request.getAddress(), request.getTimeoutSeconds());
        }

        responseObserver.onNext(toReply(r));
        responseObserver.onCompleted();
    }

    @Override
    public void decompileFunctions(DecompileFunctionsRequest request, StreamObserver<DecompileReply> responseObserver) {
        ServerCallStreamObserver<DecompileReply> observer = (ServerCallStreamObserver<DecompileReply>) responseObserver;
        // An interrupted handler cannot wait for the reader, so the sweep stops there. Nothing shipped interrupts one;
        // an executor that does must not end the stream as if every function were in it.
        boolean[] interrupted = {false};
        String pass = PassTurnInterceptor.PASS_OF_CALL.get();
        boolean[] hasTheTurn = {turn.enter(pass)};
        if (hasTheTurn[0]) {
            try {
                if (observer.isCancelled()) {
                    return;
                }
                // The engine calls the sink with its lock released, so the wait in it holds up this sweep alone (B45). The
                // sweep gives its turn up for as long: a pass can open between two functions, and waits for no reader.
                engine.decompileMany(
                        request.getAddressesList(),
                        request.getAll(),
                        request.getTimeoutSeconds(),
                        () -> !hasTheTurn[0] || observer.isCancelled() || (interrupted[0] |= Thread.currentThread().isInterrupted()),
                        result -> {
                            if (!hasTheTurn[0]) {
                                return;   // its pass has ended, and what the engine still had to say of the sweep with it
                            }
                            turn.leave();
                            hasTheTurn[0] = false;
                            if (awaitReady(observer)) {
                                observer.onNext(toReply(result));
                            } else {
                                interrupted[0] |= !observer.isCancelled();
                            }
                            hasTheTurn[0] = turn.enter(pass);
                        });
            } finally {
                if (hasTheTurn[0]) {
                    turn.leave();
                }
            }
        }
        if (observer.isCancelled()) {
            return;
        }
        if (!hasTheTurn[0]) {
            observer.onError(PassTurnInterceptor.ended().asRuntimeException());
            return;
        }
        if (interrupted[0]) {
            // Not held for the reader, which this thread can no longer wait for: one message more in the heap.
            observer.onNext(toReply(GhidraEngine.DecompileResult.failure(
                    "the server's thread was interrupted while the decompile sweep ran; ended it early with partial results")));
        }
        observer.onCompleted();
    }

    private static final long READY_POLL_MIN_MS = 1;
    private static final long READY_POLL_MAX_MS = 50;

    /**
     * Holds a stream's producer until the transport can take another message; false when the client has left, or
     * when this thread was interrupted and cannot wait.
     * grpc-java never blocks {@code onNext}: what the client has not read piles up in this JVM's heap. It polls
     * because the handler runs on the thread that would deliver an {@code onReadyHandler} (B45).
     */
    private static boolean awaitReady(ServerCallStreamObserver<?> call) {
        long pause = READY_POLL_MIN_MS;
        while (!call.isCancelled()) {
            if (call.isReady()) {
                return true;
            }
            try {
                Thread.sleep(pause);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            pause = Math.min(pause * 2, READY_POLL_MAX_MS);
        }
        return false;
    }

    private static DecompileReply toReply(GhidraEngine.DecompileResult r) {
        return DecompileReply.newBuilder()
                .setSuccess(r.success())
                .setCCode(nullToEmpty(r.cCode()))
                .setSignature(nullToEmpty(r.signature()))
                .setEntryAddress(nullToEmpty(r.entryAddress()))
                .setError(nullToEmpty(r.error()))
                .addAllAmbiguousEntries(r.ambiguousEntries())
                .setNoFunction(r.noFunction())
                .addAllInputs(r.inputs())
                .build();
    }

    @Override
    public void listFunctions(ListFunctionsRequest request, StreamObserver<ListFunctionsReply> responseObserver) {
        GhidraEngine.ListResult r = engine.listFunctions(request.getIncludeCalls());

        ListFunctionsReply.Builder reply = ListFunctionsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));

        for (GhidraEngine.FunctionSummary fn : r.functions()) {
            FunctionInfo.Builder info = FunctionInfo.newBuilder()
                    .setName(nullToEmpty(fn.name()))
                    .setEntryAddress(nullToEmpty(fn.entryAddress()))
                    .setSize(fn.size())
                    .setParameterCount(fn.parameterCount())
                    .setIsThunk(fn.thunk())
                    .addAllCalls(fn.calls())
                    .addAllCallEntries(fn.callEntries())
                    .setThunkTargetName(nullToEmpty(fn.thunkTargetName()))
                    .setThunkTargetEntry(nullToEmpty(fn.thunkTargetEntry()));
            for (GhidraEngine.BodyRange range : fn.body()) {
                info.addBody(AddressRange.newBuilder().setStart(range.start()).setEnd(range.end()));
            }
            reply.addFunctions(info);
        }

        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void getReferencesTo(ReferencesRequest request, StreamObserver<ReferencesReply> responseObserver) {
        respondReferences(engine.referencesTo(request.getAddress()), responseObserver);
    }

    @Override
    public void getReferencesFrom(ReferencesRequest request, StreamObserver<ReferencesReply> responseObserver) {
        respondReferences(engine.referencesFrom(request.getAddress()), responseObserver);
    }

    @Override
    public void getFunctionReferences(ReferencesRequest request, StreamObserver<ReferencesReply> responseObserver) {
        respondReferences(engine.functionReferences(request.getAddress()), responseObserver);
    }

    private static void respondReferences(GhidraEngine.ReferencesResult r, StreamObserver<ReferencesReply> observer) {
        ReferencesReply.Builder reply = ReferencesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));

        for (GhidraEngine.ReferenceSummary ref : r.references()) {
            reply.addReferences(toProto(ref));
        }

        observer.onNext(reply.build());
        observer.onCompleted();
    }

    private static Reference toProto(GhidraEngine.ReferenceSummary ref) {
        return Reference.newBuilder()
                .setFromAddress(nullToEmpty(ref.fromAddress()))
                .setToAddress(nullToEmpty(ref.toAddress()))
                .setReferenceType(nullToEmpty(ref.referenceType()))
                .setIsCall(ref.call())
                .setIsJump(ref.jump())
                .setIsData(ref.data())
                .setOperandIndex(ref.operandIndex())
                .setIsPrimary(ref.primary())
                .setTailCall(ref.tailCall())
                .build();
    }

    @Override
    public void listReferences(ListReferencesRequest request, StreamObserver<ListReferencesReply> responseObserver) {
        GhidraEngine.ReferencePage page = engine.listReferences(
                request.getStart(), request.getEnd(), request.getDirection(), request.getSkip(), request.getLimit());
        ListReferencesReply.Builder reply = ListReferencesReply.newBuilder()
                .setSuccess(page.success())
                .setError(nullToEmpty(page.error()))
                .setNextStart(nullToEmpty(page.nextStart()))
                .setNextSkip(page.nextSkip());
        for (GhidraEngine.ReferenceSummary ref : page.references()) {
            reply.addReferences(toProto(ref));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listSymbols(ListSymbolsRequest request, StreamObserver<ListSymbolsReply> responseObserver) {
        respondSymbols(engine.listSymbols(request.getIncludeDynamic(), request.getName()), responseObserver);
    }

    @Override
    public void getSymbolsAt(SymbolsAtRequest request, StreamObserver<ListSymbolsReply> responseObserver) {
        respondSymbols(engine.symbolsAt(request.getAddress()), responseObserver);
    }

    @Override
    public void renameSymbol(RenameSymbolRequest request, StreamObserver<RenameSymbolReply> responseObserver) {
        GhidraEngine.RenameResult r = engine.renameSymbol(
                request.getAddress(), request.getOldName(), request.getNewName());
        responseObserver.onNext(RenameSymbolReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setAddress(nullToEmpty(r.address()))
                .setNewName(nullToEmpty(r.newName()))
                .setReplaced(nullToEmpty(r.replaced()))
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void createLabel(CreateLabelRequest request, StreamObserver<MarkupAckReply> responseObserver) {
        respondMarkupAck(engine.createLabel(request.getAddress(), request.getName()), responseObserver);
    }

    @Override
    public void defineFunction(DefineFunctionRequest request, StreamObserver<DefineFunctionReply> responseObserver) {
        GhidraEngine.DefineFunctionResult r = engine.defineFunction(request.getAddress(), request.getName());
        DefineFunctionReply.Builder reply = DefineFunctionReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setRefusal(nullToEmpty(r.refusal()))
                .setReason(nullToEmpty(r.reason()))
                .setEntry(nullToEmpty(r.entry()))
                .setName(nullToEmpty(r.name()))
                .setInstructionCount(r.instructionCount())
                .setCarvedFrom(nullToEmpty(r.carvedFrom()))
                .setInstructionSetBit(r.instructionSetBit())
                .addAllAlsoMade(madeFunctions(r.alsoMade()));
        for (GhidraEngine.BodyRange range : r.body()) {
            reply.addBody(AddressRange.newBuilder().setStart(range.start()).setEnd(range.end()));
        }
        for (GhidraEngine.DecodingStop stop : r.decodingStopped()) {
            reply.addDecodingStopped(DecodingStop.newBuilder().setAddress(stop.address()).setReason(stop.reason()));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void definePointedFunctions(
            DefinePointedFunctionsRequest request, StreamObserver<DefinePointedFunctionsReply> responseObserver) {
        GhidraEngine.PointedFunctionsResult r = engine.definePointedFunctions(request.getAddress(), request.getCount());
        DefinePointedFunctionsReply.Builder reply = DefinePointedFunctionsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setChanged(r.changed());
        for (GhidraEngine.SeedOutcome row : r.pointers()) {
            reply.addPointers(seedOutcome(row));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void defineStruct(DefineStructRequest request, StreamObserver<DefineStructReply> responseObserver) {
        java.util.List<GhidraEngine.StructFieldSpec> fields = new java.util.ArrayList<>();
        for (StructFieldSpec field : request.getFieldsList()) {
            fields.add(new GhidraEngine.StructFieldSpec(
                    Integer.toUnsignedLong(field.getOffset()), field.getType(), field.getName()));
        }
        GhidraEngine.DefineStructResult r = engine.defineStruct(
                request.getName(), fields, request.getSize(), request.getCSource(), request.getKeepStandingList(), request.getReplace(),
                request.getCheckOnly());
        DefineStructReply.Builder reply = DefineStructReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setRefusal(nullToEmpty(r.refusal()))
                .setReason(nullToEmpty(r.reason()))
                .setChanged(r.changed());
        for (GhidraEngine.DefinedType type : r.types()) {
            reply.addDefinedTypes(DefinedType.newBuilder()
                    .setName(type.name())
                    .setPath(type.path())
                    .setKind(type.kind())
                    .setSize(type.size())
                    .setOutcome(type.outcome())
                    .setStood(nullToEmpty(type.stood())));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static SeedOutcome seedOutcome(GhidraEngine.SeedOutcome seed) {
        return SeedOutcome.newBuilder()
                .setKind(seed.kind())
                .setAddress(seed.address())
                .setOutcome(seed.outcome())
                .setReason(nullToEmpty(seed.reason()))
                .setDetail(nullToEmpty(seed.detail()))
                .setName(nullToEmpty(seed.name()))
                .setCarvedFrom(nullToEmpty(seed.carvedFrom()))
                .setReplacedName(nullToEmpty(seed.replacedName()))
                .setTarget(nullToEmpty(seed.target()))
                .setInstructionSetBit(seed.instructionSetBit())
                .addAllAlsoMade(madeFunctions(seed.alsoMade()))
                .build();
    }

    private static java.util.List<MadeFunction> madeFunctions(java.util.List<GhidraEngine.MadeFunction> made) {
        return made.stream()
                .map(f -> MadeFunction.newBuilder().setEntry(f.entry()).setName(f.name()).setInstructionSetBit(f.instructionSetBit()).build())
                .toList();
    }

    @Override
    public void analyze(AnalyzeRequest request, StreamObserver<AnalyzeReply> responseObserver) {
        GhidraEngine.AnalyzeResult r = engine.analyze(request.getAnalyzerOptionsMap(), request.getStart(), request.getEnd());
        AnalyzeReply.Builder reply = AnalyzeReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setFunctionsBefore(r.functionsBefore())
                .setFunctionsAfter(r.functionsAfter())
                .setInstructionsBefore(r.instructionsBefore())
                .setInstructionsAfter(r.instructionsAfter())
                .setElapsedMs(r.elapsedMs());
        for (GhidraEngine.AnalyzerOutcome analyzer : r.analyzers()) {
            reply.addAnalyzers(AnalyzerOutcome.newBuilder()
                    .setName(analyzer.name())
                    .setEnabled(analyzer.enabled())
                    .setStatus(analyzer.status()));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void findBytes(FindBytesRequest request, StreamObserver<FindBytesReply> responseObserver) {
        GhidraEngine.FindBytesResult r = engine.findBytes(
                request.getPattern().toByteArray(),
                request.getMask().toByteArray(),
                request.getStart(),
                request.getEnd(),
                request.getLimit(),
                request.getAlignment(),
                request.getRuns());
        FindBytesReply.Builder reply = FindBytesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setNextStart(nullToEmpty(r.nextStart()))
                .setSearchedBytes(r.searchedBytes());
        for (GhidraEngine.ByteMatch m : r.matches()) {
            reply.addMatches(ByteMatch.newBuilder()
                    .setAddress(nullToEmpty(m.address()))
                    .setBlock(nullToEmpty(m.block()))
                    .setFunctionName(nullToEmpty(m.functionName()))
                    .setFunctionEntry(nullToEmpty(m.functionEntry()))
                    .setBytes(ByteString.copyFrom(m.bytes() == null ? new byte[0] : m.bytes()))
                    .setRunCount(m.runCount())
                    .setRunLast(nullToEmpty(m.runLast())));
        }
        r.searchedBlocks().forEach(b -> reply.addSearchedBlocks(toExtent(b)));
        r.skippedUninitialized().forEach(b -> reply.addSkippedUninitialized(toExtent(b)));
        r.skippedNotLoaded().forEach(b -> reply.addSkippedNotLoaded(toExtent(b)));
        r.skippedMapped().forEach(b -> reply.addSkippedMapped(toExtent(b)));
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void findValues(FindValuesRequest request, StreamObserver<FindValuesReply> responseObserver) {
        GhidraEngine.FindValuesResult r = engine.findValues(
                request.getMinValue(),
                request.getMaxValue(),
                request.getValueSize(),
                request.getAlignment(),
                request.getStart(),
                request.getEnd(),
                request.getLimit(),
                request.getRuns());
        FindValuesReply.Builder reply = FindValuesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setNextStart(nullToEmpty(r.nextStart()))
                .setSearchedBytes(r.searchedBytes());
        for (GhidraEngine.ValueMatch m : r.matches()) {
            ValueMatch.Builder match = ValueMatch.newBuilder()
                    .setAddress(nullToEmpty(m.address()))
                    .setValue(m.value())
                    .setBlock(nullToEmpty(m.block()))
                    .setFunctionName(nullToEmpty(m.functionName()))
                    .setFunctionEntry(nullToEmpty(m.functionEntry()))
                    .setCodeUnit(nullToEmpty(m.codeUnit()))
                    .setCodeUnitStart(nullToEmpty(m.codeUnitStart()))
                    .setRunCount(m.runCount())
                    .setRunLast(nullToEmpty(m.runLast()))
                    .setReferrerCount(m.referrerCount());
            for (GhidraEngine.ValueReferrer from : m.referrers()) {
                match.addReferrers(ValueReferrer.newBuilder()
                        .setFromAddress(nullToEmpty(from.fromAddress()))
                        .setReferenceType(nullToEmpty(from.referenceType()))
                        .setFunctionName(nullToEmpty(from.functionName()))
                        .setFunctionEntry(nullToEmpty(from.functionEntry())));
            }
            reply.addMatches(match);
        }
        r.searchedBlocks().forEach(b -> reply.addSearchedBlocks(toExtent(b)));
        r.skippedUninitialized().forEach(b -> reply.addSkippedUninitialized(toExtent(b)));
        r.skippedNotLoaded().forEach(b -> reply.addSkippedNotLoaded(toExtent(b)));
        r.skippedMapped().forEach(b -> reply.addSkippedMapped(toExtent(b)));
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static BlockExtent toExtent(GhidraEngine.BlockExtent b) {
        return BlockExtent.newBuilder()
                .setName(nullToEmpty(b.name()))
                .setStart(nullToEmpty(b.start()))
                .setSize(b.size())
                .build();
    }

    private static void respondSymbols(GhidraEngine.SymbolsResult r, StreamObserver<ListSymbolsReply> observer) {
        ListSymbolsReply.Builder reply = ListSymbolsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));

        for (GhidraEngine.SymbolSummary s : r.symbols()) {
            reply.addSymbols(GhidraSymbol.newBuilder()
                    .setName(nullToEmpty(s.name()))
                    .setAddress(nullToEmpty(s.address()))
                    .setSymbolType(nullToEmpty(s.symbolType()))
                    .setSource(nullToEmpty(s.source()))
                    .setIsPrimary(s.primary())
                    .setIsGlobal(s.global())
                    .build());
        }

        observer.onNext(reply.build());
        observer.onCompleted();
    }

    @Override
    public void readBytes(ReadBytesRequest request, StreamObserver<ReadBytesReply> responseObserver) {
        GhidraEngine.BytesResult r = engine.readBytes(request.getAddress(), request.getLength());
        responseObserver.onNext(ReadBytesReply.newBuilder()
                .setSuccess(r.success())
                .setData(ByteString.copyFrom(r.data()))
                .setAddress(nullToEmpty(r.address()))
                .setNextAddress(nullToEmpty(r.nextAddress()))
                .setError(nullToEmpty(r.error()))
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void describeAddress(DescribeAddressRequest request, StreamObserver<DescribeAddressReply> responseObserver) {
        GhidraEngine.AddressResult r = engine.describeAddress(request.getAddress(), request.getLength());
        responseObserver.onNext(DescribeAddressReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setAddress(nullToEmpty(r.address()))
                .setMemoryBlock(nullToEmpty(r.memoryBlock()))
                .setFunctionName(nullToEmpty(r.functionName()))
                .setFunctionEntry(nullToEmpty(r.functionEntry()))
                .setCodeUnit(nullToEmpty(r.codeUnit()))
                .setCodeUnitStart(nullToEmpty(r.codeUnitStart()))
                .setLastAddress(nullToEmpty(r.lastAddress()))
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void getInstructions(InstructionsRequest request, StreamObserver<InstructionsReply> responseObserver) {
        GhidraEngine.InstructionsResult r = engine.instructionsAt(request.getAddress(), request.getMaxInstructions());

        InstructionsReply.Builder reply = InstructionsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        if (r.skippedBytes() >= 0) {
            reply.setSkippedBytes(r.skippedBytes());
        }

        for (GhidraEngine.InstructionInfo i : r.instructions()) {
            reply.addInstructions(instruction(i));
        }

        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static Instruction instruction(GhidraEngine.InstructionInfo i) {
        Instruction.Builder instruction = Instruction.newBuilder()
                .setAddress(nullToEmpty(i.address()))
                .setMnemonic(nullToEmpty(i.mnemonic()))
                .setRepresentation(nullToEmpty(i.representation()))
                .setRawBytes(ByteString.copyFrom(i.rawBytes()))
                .setLength(i.length())
                .setMaskedRepresentation(nullToEmpty(i.maskedRepresentation()))
                .addAllConstants(i.constants());
        for (GhidraEngine.ListingStackVariable place : i.stackVariables()) {
            instruction.addStackVariables(ListingStackVariable.newBuilder()
                    .setFrameOffset(place.frameOffset())
                    .setName(nullToEmpty(place.name()))
                    .setStorage(nullToEmpty(place.storage())));
        }
        for (GhidraEngine.ListingOperand operand : i.operands()) {
            instruction.addOperands(ListingOperand.newBuilder()
                    .setText(nullToEmpty(operand.text()))
                    .setIsAddress(operand.address())
                    .setPcRelative(operand.pcRelative())
                    .setFlowTarget(operand.flowTarget())
                    .setSeparatorBefore(nullToEmpty(operand.separatorBefore()))
                    .setMaskedText(nullToEmpty(operand.maskedText())));
        }
        return instruction.build();
    }

    @Override
    public void getFlowBody(FlowBodyRequest request, StreamObserver<FlowBodyReply> responseObserver) {
        GhidraEngine.FlowBodyResult r = engine.flowBodyAt(request.getAddress(), request.getMaxInstructions());

        FlowBodyReply.Builder reply = FlowBodyReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setHeldBy(nullToEmpty(r.heldBy()))
                .setEntry(nullToEmpty(r.entry()))
                .setSize(r.size())
                .setDecodedInstructions(r.decodedInstructions())
                .addAllCalls(r.calls())
                .addAllCallEntries(r.callEntries())
                .setTruncated(r.truncated());
        for (GhidraEngine.BodyRange range : r.body()) {
            reply.addBody(AddressRange.newBuilder().setStart(range.start()).setEnd(range.end()));
        }
        for (GhidraEngine.InstructionInfo i : r.instructions()) {
            reply.addInstructions(instruction(i));
        }
        for (GhidraEngine.DecodingStop stop : r.stops()) {
            reply.addDecodingStopped(DecodingStop.newBuilder().setAddress(stop.address()).setReason(stop.reason()));
        }

        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void decodeInstructions(DecodeInstructionsRequest request, StreamObserver<DecodeInstructionsReply> responseObserver) {
        GhidraEngine.DecodeResult r = engine.decodeInstructions(
                request.getAddress(), request.getCount(), request.getLanguageId(), toContext(request.getContextList()));

        DecodeInstructionsReply.Builder reply = DecodeInstructionsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setLanguageId(nullToEmpty(r.languageId()))
                .setStoppedAt(nullToEmpty(r.stoppedAt()))
                .setStopReason(nullToEmpty(r.stopReason()));
        for (GhidraEngine.DecodedInstruction i : r.instructions()) {
            reply.addInstructions(DecodedInstruction.newBuilder()
                    .setAddress(nullToEmpty(i.address()))
                    .setMnemonic(nullToEmpty(i.mnemonic()))
                    .setRepresentation(nullToEmpty(i.representation()))
                    .setRawBytes(ByteString.copyFrom(i.rawBytes()))
                    .setFlow(nullToEmpty(i.flow()))
                    .setInListing(nullToEmpty(i.inListing()))
                    .build());
        }

        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void getFunction(FunctionRequest request, StreamObserver<FunctionDetailReply> responseObserver) {
        GhidraEngine.FunctionDetailResult r = engine.getFunction(
                request.getAddress(), request.getName(), request.getIncludeCallers());

        FunctionDetailReply.Builder reply = FunctionDetailReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .addAllAmbiguousEntries(r.ambiguousEntries());

        if (r.success() && r.function() != null) {
            GhidraEngine.FunctionDetailInfo f = r.function();
            FunctionDetail.Builder detail = FunctionDetail.newBuilder()
                    .setName(nullToEmpty(f.name()))
                    .setEntryAddress(nullToEmpty(f.entryAddress()))
                    .setSignature(nullToEmpty(f.signature()))
                    .setReturnType(nullToEmpty(f.returnType()))
                    .setCallingConvention(nullToEmpty(f.callingConvention()))
                    .setNoReturn(f.noReturn())
                    .setVarargs(f.varargs())
                    .setInline(f.inline())
                    .setSize(f.size())
                    .addAllCallers(f.callers())
                    .setThunkTargetEntry(nullToEmpty(f.thunkTargetEntry()));
            for (GhidraEngine.VariableInfo v : f.parameters()) {
                detail.addParameters(toVariable(v));
            }
            for (GhidraEngine.VariableInfo v : f.localVariables()) {
                detail.addLocalVariables(toVariable(v));
            }
            reply.setFunction(detail.build());
        }

        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static Variable toVariable(GhidraEngine.VariableInfo v) {
        return Variable.newBuilder()
                .setName(nullToEmpty(v.name()))
                .setDataType(nullToEmpty(v.dataType()))
                .setStorage(nullToEmpty(v.storage()))
                .build();
    }

    @Override
    public void getDataAt(DataAtRequest request, StreamObserver<DataReply> responseObserver) {
        respondData(engine.dataAt(request.getAddress(), request.getDataType()), responseObserver);
    }

    @Override
    public void listDataItems(ListDataItemsRequest request, StreamObserver<ListDataItemsReply> responseObserver) {
        GhidraEngine.DataItemsPage page = engine.listDataItems(
                request.getStart(), request.getEnd(), request.getDataType(), request.getLimit());
        ListDataItemsReply.Builder reply = ListDataItemsReply.newBuilder()
                .setSuccess(page.success())
                .setError(nullToEmpty(page.error()))
                .setNextStart(nullToEmpty(page.nextStart()));
        page.items().forEach(d -> reply.addItems(toDataItem(d)));
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void applyDataType(ApplyDataTypeRequest request, StreamObserver<ApplyDataTypeReply> responseObserver) {
        GhidraEngine.ApplyDataTypeResult r = engine.applyDataType(request.getAddress(), request.getDataType());
        ApplyDataTypeReply.Builder reply = ApplyDataTypeReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setReplaced(nullToEmpty(r.replaced()))
                .setResolved(nullToEmpty(r.resolved()))
                .setDisplaced(nullToEmpty(r.displaced()))
                .setUnknownType(r.unknownType());
        if (r.data() != null) {
            reply.setData(toDataItem(r.data()));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void previewDataType(PreviewDataTypeRequest request, StreamObserver<PreviewDataTypeReply> responseObserver) {
        GhidraEngine.DataTypePreview r = engine.previewDataType(request.getAddress(), request.getDataType());
        PreviewDataTypeReply.Builder reply = PreviewDataTypeReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setReplaced(nullToEmpty(r.replaced()))
                .setDisplaced(nullToEmpty(r.displaced()))
                .setFirstInstruction(nullToEmpty(r.firstInstruction()))
                .setUnknownType(r.unknownType());
        r.taken().forEach(taken -> reply.addTaken(toTakenData(taken)));
        if (r.heldShort() != null) {
            reply.setHeldShort(toTakenData(r.heldShort()));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static TakenData toTakenData(GhidraEngine.TakenData taken) {
        return TakenData.newBuilder()
                .setAddress(nullToEmpty(taken.address()))
                .setDataType(nullToEmpty(taken.dataType()))
                .setLength(taken.length())
                .addAllMadeOf(taken.madeOf())
                .build();
    }

    @Override
    public void listDataTypes(DataTypesRequest request, StreamObserver<DataTypesReply> responseObserver) {
        GhidraEngine.DataTypesResult r = engine.listDataTypes(request.getNameContains());
        DataTypesReply.Builder reply = DataTypesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.DataTypeSummary dt : r.dataTypes()) {
            reply.addDataTypes(DataTypeInfo.newBuilder()
                    .setName(nullToEmpty(dt.name()))
                    .setDisplayName(nullToEmpty(dt.displayName()))
                    .setPath(nullToEmpty(dt.path()))
                    .setKind(nullToEmpty(dt.kind()))
                    .setLength(dt.length())
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listLanguages(ListLanguagesRequest request, StreamObserver<ListLanguagesReply> responseObserver) {
        GhidraEngine.LanguagesResult r = engine.listLanguages(request.getNameContains(), request.getCompareVariants());
        ListLanguagesReply.Builder reply = ListLanguagesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.LanguageInfo l : r.languages()) {
            reply.addLanguages(LanguageDescriptor.newBuilder()
                    .setId(nullToEmpty(l.id()))
                    .setProcessor(nullToEmpty(l.processor()))
                    .setEndian(nullToEmpty(l.endian()))
                    .setSize(l.size())
                    .setVariant(nullToEmpty(l.variant()))
                    .setDescription(nullToEmpty(l.description()))
                    .addAllNotDecoded(l.notDecoded().stream()
                            .map(g -> VariantGap.newBuilder()
                                    .setLanguageId(g.languageId())
                                    .setEncodings(g.encodings())
                                    .addAllMnemonics(g.mnemonics())
                                    .build())
                            .toList())
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listMemoryBlocks(ListMemoryBlocksRequest request, StreamObserver<ListMemoryBlocksReply> responseObserver) {
        GhidraEngine.MemoryBlocksResult r = engine.listMemoryBlocks();
        ListMemoryBlocksReply.Builder reply = ListMemoryBlocksReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.MemoryBlockInfo b : r.blocks()) {
            reply.addBlocks(MemoryBlockInfo.newBuilder()
                    .setName(nullToEmpty(b.name()))
                    .setStart(nullToEmpty(b.start()))
                    .setEnd(nullToEmpty(b.end()))
                    .setSize(b.size())
                    .setInitialized(b.initialized())
                    .setRead(b.read())
                    .setWrite(b.write())
                    .setExecute(b.execute())
                    .setFileBacked(b.fileBacked())
                    .setLoaded(b.loaded())
                    .setOverlay(b.overlay())
                    .setVolatile(b.isVolatile())
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void findStrings(FindStringsRequest request, StreamObserver<FindStringsReply> responseObserver) {
        GhidraEngine.FindStringsResult r = engine.findStrings(request.getSubstring(), request.getLimit());
        FindStringsReply.Builder reply = FindStringsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setTruncated(r.truncated())
                .setSearchedStrings(r.searchedStrings());
        r.blocksWithoutStrings().forEach(b -> reply.addBlocksWithoutStrings(toExtent(b)));
        for (GhidraEngine.FoundStringInfo s : r.strings()) {
            reply.addStrings(FoundStringInfo.newBuilder()
                    .setAddress(nullToEmpty(s.address()))
                    .setText(nullToEmpty(s.text()))
                    .setIsUnicode(s.unicode())
                    .addAllXrefFrom(s.xrefFrom())
                    .setCharset(nullToEmpty(s.charset()))
                    .setLength(s.length())
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listImports(ListImportsRequest request, StreamObserver<ListImportsReply> responseObserver) {
        GhidraEngine.ImportsResult r = engine.listImports(request.getLibrary());
        ListImportsReply.Builder reply = ListImportsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.ImportInfo i : r.imports()) {
            reply.addImports(ImportInfo.newBuilder()
                    .setName(nullToEmpty(i.name()))
                    .setLibrary(nullToEmpty(i.library()))
                    .setExternalAddress(nullToEmpty(i.externalAddress()))
                    .setResolvedAddress(nullToEmpty(i.resolvedAddress()))
                    .setIsFunction(i.isFunction())
                    .setOriginalName(nullToEmpty(i.originalName()))
                    .setOrdinal(i.ordinal())
                    .setSlotAddress(nullToEmpty(i.slotAddress()))
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listExports(ListExportsRequest request, StreamObserver<ListExportsReply> responseObserver) {
        GhidraEngine.ExportsResult r = engine.listExports();
        ListExportsReply.Builder reply = ListExportsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.ExportInfo e : r.exports()) {
            reply.addExports(ExportInfo.newBuilder()
                    .setAddress(nullToEmpty(e.address()))
                    .setName(nullToEmpty(e.name()))
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void getDataType(GetDataTypeRequest request, StreamObserver<GetDataTypeReply> responseObserver) {
        GhidraEngine.DataTypeLayoutResult r = engine.getDataType(request.getName());
        GetDataTypeReply.Builder reply = GetDataTypeReply.newBuilder()
                .setSuccess(r.success())
                .setKind(nullToEmpty(r.kind()))
                .setName(nullToEmpty(r.name()))
                .setTotalLength(r.totalLength())
                .setIsSigned(r.signed())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.TypeMember m : r.members()) {
            reply.addMembers(DataTypeMember.newBuilder()
                    .setOrdinal(m.ordinal())
                    .setOffset(m.offset())
                    .setLength(m.length())
                    .setFieldName(nullToEmpty(m.fieldName()))
                    .setDataType(nullToEmpty(m.dataType()))
                    .setComment(nullToEmpty(m.comment()))
                    .setIsBitfield(m.bitfield())
                    .build());
        }
        for (GhidraEngine.EnumConstant ec : r.enumConstants()) {
            reply.addEnumConstants(EnumConstant.newBuilder()
                    .setName(nullToEmpty(ec.name()))
                    .setValue(ec.value())
                    .setComment(nullToEmpty(ec.comment()))
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void listProjectPrograms(ListProjectProgramsRequest request,
                                    StreamObserver<ListProjectProgramsReply> responseObserver) {
        GhidraEngine.ProjectProgramsResult r = engine.listProjectPrograms(request.getProjectPath());
        ListProjectProgramsReply.Builder reply = ListProjectProgramsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.ProjectProgram p : r.programs()) {
            reply.addPrograms(ProjectProgram.newBuilder()
                    .setName(nullToEmpty(p.name()))
                    .setPath(nullToEmpty(p.path()))
                    .setLanguageId(nullToEmpty(p.languageId()))
                    .setSha256(nullToEmpty(p.sha256())));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void runScript(RunScriptRequest request, StreamObserver<RunScriptReply> responseObserver) {
        ServerCallStreamObserver<RunScriptReply> call = (ServerCallStreamObserver<RunScriptReply>) responseObserver;
        GhidraEngine.ScriptResult r = engine.runScript(request.getScriptPath(), request.getArgsList(), call::isCancelled);
        RunScriptReply.Builder reply = RunScriptReply.newBuilder()
                .setSuccess(r.success())
                .setStdout(nullToEmpty(r.stdout()))
                .setStderr(nullToEmpty(r.stderr()))
                .setError(nullToEmpty(r.error()))
                .setStack(nullToEmpty(r.stack()));
        if (r.effects() != null) {
            ScriptEffects.Builder effects = ScriptEffects.newBuilder()
                    .putAllCounts(r.effects().counts())
                    .setComplete(r.effects().complete())
                    .setRowsDropped(r.effects().rowsDropped());
            for (GhidraEngine.ScriptEffectRow row : r.effects().rows()) {
                effects.addRows(ScriptEffectRow.newBuilder()
                        .setKind(row.kind())
                        .setAddress(row.address())
                        .setOldValue(row.oldValue())
                        .setNewValue(row.newValue())
                        .setCommentSlot(row.commentSlot()));
            }
            reply.setEffects(effects);
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void getFlowGaps(FlowGapsRequest request, StreamObserver<FlowGapsReply> responseObserver) {
        GhidraEngine.FlowGapsResult r = engine.flowGaps(request.getAddressesList(), request.getLanguageIdsList());
        responseObserver.onNext(FlowGapsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setUnresolvedComputedJumps(r.unresolvedComputedJumps().count())
                .addAllUnresolvedComputedJumpSamples(r.unresolvedComputedJumps().samples())
                .setUnresolvedCallSites(r.unresolvedCallSites().count())
                .addAllUnresolvedCallSiteSamples(r.unresolvedCallSites().samples())
                .setUnattributedCallRefs(r.unattributedCallRefs())
                .setUndecodableFlowTargets(r.undecodableFlowTargets().count())
                .addAllUndecodableFlowSamples(r.undecodableFlowTargets().samples())
                .setUndecodableFillTargets(r.undecodableFillTargets())
                .addAllDecodedByVariants(r.decodedByVariants().stream()
                        .map(v -> VariantDecodes.newBuilder()
                                .setLanguageId(v.languageId())
                                .setFlowTargets(v.flowTargets())
                                .build())
                        .toList())
                .addAllDecodedUnderContext(r.decodedUnderContext().stream()
                        .map(c -> ContextDecodes.newBuilder()
                                .setField(c.field())
                                .setValue(c.value())
                                .setFlowTargets(c.flowTargets())
                                .build())
                        .toList())
                .setFlowsIntoInstructions(r.flowsIntoInstructions().count())
                .addAllFlowsIntoInstructionSamples(r.flowsIntoInstructions().samples())
                .setMisalignedInstructions(r.misalignedInstructions().count())
                .addAllMisalignedInstructionSamples(r.misalignedInstructions().samples())
                .setInstructionAlignment(r.instructionAlignment())
                .setCallsIntoNoFunction(r.callsIntoNoFunction().count())
                .addAllCallsIntoNoFunctionSamples(r.callsIntoNoFunction().samples())
                .setContextTriedTargets(r.contextTriedTargets())
                .setInstructionsOutsideFunctions(r.instructionsOutsideFunctions())
                .setRunsOutsideFunctions(r.runsOutsideFunctions().count())
                .addAllRunsOutsideFunctionsSamples(r.runsOutsideFunctions().samples())
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void listFlowGapSites(FlowGapSitesRequest request, StreamObserver<FlowGapSitesReply> responseObserver) {
        GhidraEngine.FlowGapSitesResult r =
                engine.flowGapSites(request.getKindsList(), request.getStart(), request.getEnd(), request.getLimit());
        responseObserver.onNext(FlowGapSitesReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .addAllSites(r.sites().stream()
                        .map(site -> FlowGapSite.newBuilder()
                                .setKind(site.kind())
                                .setAddress(site.address())
                                .setFunctionEntry(site.functionEntry())
                                .setFunctionName(site.functionName())
                                .setTarget(site.target())
                                .setTargetFunctionEntry(site.targetFunctionEntry())
                                .setTargetFunctionName(site.targetFunctionName())
                                .build())
                        .toList())
                .setNextStart(r.nextStart())
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void fieldAccess(FieldAccessRequest request, StreamObserver<FieldAccessReply> responseObserver) {
        // Unset, not zero, is how a request says every offset: offset 0 is a field like any other.
        GhidraEngine.FieldAccessFilter filter = new GhidraEngine.FieldAccessFilter(
                request.getBase(), request.hasFieldOffset() ? request.getFieldOffset() : null, request.getFieldSize());
        GhidraEngine.FieldAccessResult r = engine.fieldAccess(
                request.getAddressesList(), request.getOffset(), request.getLimit(), request.getTimeoutSeconds(), filter,
                request.getMaxRows());
        FieldAccessReply.Builder reply = FieldAccessReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setTotal(r.total())
                .setFunctionsRead(r.functionsRead())
                .setStoppedBy(nullToEmpty(r.stoppedBy()));
        for (GhidraEngine.FieldAccessRow row : r.accesses()) {
            reply.addAccesses(FieldAccessRow.newBuilder()
                    .setAddress(nullToEmpty(row.address()))
                    .setFunctionEntry(nullToEmpty(row.functionEntry()))
                    .setFunctionName(nullToEmpty(row.functionName()))
                    .setKind(nullToEmpty(row.kind()))
                    .setBase(nullToEmpty(row.base()))
                    .setVariable(nullToEmpty(row.variable()))
                    .setOffset(row.offset())
                    .setSize(row.size())
                    .setIndexed(row.indexed())
                    .setBaseMayHaveChanged(row.baseMayHaveChanged())
                    .addAllMergedWith(row.mergedWith())
                    .setWiderThanInstruction(row.widerThanInstruction()));
        }
        for (GhidraEngine.FieldAccessFailure failure : r.failures()) {
            reply.addFailures(FieldAccessFailure.newBuilder()
                    .setFunctionEntry(nullToEmpty(failure.functionEntry()))
                    .setFunctionName(nullToEmpty(failure.functionName()))
                    .setError(nullToEmpty(failure.error())));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void findUndefinedCode(UndefinedCodeRequest request, StreamObserver<UndefinedCodeReply> responseObserver) {
        GhidraEngine.UndefinedCodeResult r = engine.findUndefinedCode(
                request.getStart(), request.getEnd(), request.getMinInstructions(), request.getLimit(), request.getCountAll());
        responseObserver.onNext(UndefinedCodeReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .addAllRuns(r.runs().stream()
                        .map(run -> UndefinedCodeRun.newBuilder()
                                .setAddress(run.address())
                                .setLength(run.length())
                                .setInstructions(run.instructions())
                                .setEndsWith(run.endsWith())
                                .build())
                        .toList())
                .setNextStart(r.nextStart())
                .setTotal(r.total())
                .setComplete(r.complete())
                .setStoppedAt(r.stoppedAt())
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void getInstructionCensus(InstructionCensusRequest request, StreamObserver<InstructionCensusReply> responseObserver) {
        GhidraEngine.CensusResult r = engine.instructionCensus(request.getStart(), request.getEnd(), request.getLanguageId(),
                request.getWalk(), request.getValueBits(), request.getLimit());
        responseObserver.onNext(InstructionCensusReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setLanguageId(r.languageId())
                .setWalk(r.walk())
                .setAlignment(r.alignment())
                .setInstructions(r.instructions())
                .setInstructionBytes(r.instructionBytes())
                .setUndecodableBytes(r.undecodableBytes())
                .setFillBytes(r.fillBytes())
                .setDataBytes(r.dataBytes())
                .setMisalignedInstructions(r.misalignedInstructions())
                .setMnemonicsTotal(r.mnemonicsTotal())
                .addAllMnemonics(r.mnemonics().stream().map(GhidraSharpServiceImpl::censusMnemonic).toList())
                .setVariantOnlyInstructions(r.variantOnlyInstructions())
                .setVariantOnlyMnemonics(r.variantOnlyMnemonics())
                .addAllVariantOnly(r.variantOnly().stream().map(GhidraSharpServiceImpl::censusMnemonic).toList())
                .setLoads(r.loads())
                .setLoadsWithoutValue(r.loadsWithoutValue())
                .setValueRangesTotal(r.valueRangesTotal())
                .addAllValueRanges(r.valueRanges().stream()
                        .map(range -> CensusValueRange.newBuilder()
                                .setStart(range.start())
                                .setEnd(range.end())
                                .setLoads(range.loads())
                                .addAllSamples(range.samples().stream()
                                        .map(load -> CensusLoad.newBuilder()
                                                .setAddress(load.address())
                                                .setReadAddress(load.readAddress())
                                                .setValue(load.value())
                                                .setSize(load.size())
                                                .build())
                                        .toList())
                                .build())
                        .toList())
                .setNextStart(r.nextStart())
                .build());
        responseObserver.onCompleted();
    }

    private static CensusMnemonic censusMnemonic(GhidraEngine.CensusMnemonic row) {
        return CensusMnemonic.newBuilder().setMnemonic(row.mnemonic()).setCount(row.count()).addAllSamples(row.samples()).build();
    }

    @Override
    public void callArguments(CallArgumentsRequest request, StreamObserver<CallArgumentsReply> responseObserver) {
        GhidraEngine.CallArgumentsResult r = engine.callArguments(
                request.getAddress(), request.getCallSite(), request.getOffset(), request.getLimit(), request.getTimeoutSeconds());
        CallArgumentsReply.Builder reply = CallArgumentsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setFunctionEntry(nullToEmpty(r.functionEntry()))
                .setTotal(r.total())
                .setOtherReferences(r.otherReferences());
        for (GhidraEngine.CallSiteArguments site : r.sites()) {
            CallSite.Builder out = CallSite.newBuilder()
                    .setAddress(nullToEmpty(site.address()))
                    .setCallerEntry(nullToEmpty(site.callerEntry()))
                    .setCallerName(nullToEmpty(site.callerName()))
                    .setError(nullToEmpty(site.error()))
                    .setConvention(nullToEmpty(site.convention()));
            for (GhidraEngine.CallArgumentValue argument : site.arguments()) {
                CallArgument.Builder value = CallArgument.newBuilder()
                        .setIndex(argument.index())
                        .setDataType(nullToEmpty(argument.dataType()))
                        .setVariable(nullToEmpty(argument.variable()))
                        .setTargetName(nullToEmpty(argument.targetName()))
                        .setTargetValue(nullToEmpty(argument.targetValue()))
                        .setStorage(nullToEmpty(argument.storage()))
                        .setStorageSource(nullToEmpty(argument.storageSource()));
                // Unset, not empty, is how a reply says the value is not a constant.
                if (argument.constant() != null) {
                    value.setConstant(argument.constant());
                }
                // Unset, not zero, is how a reply says the value points into no frame: offset 0 is a place like any other.
                if (argument.frameOffset() != null) {
                    value.setFrameOffset(argument.frameOffset());
                }
                out.addArguments(value);
            }
            reply.addSites(out);
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static void respondData(GhidraEngine.DataResult r, StreamObserver<DataReply> observer) {
        DataReply.Builder reply = DataReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        if (r.data() != null) {
            reply.setData(toDataItem(r.data()));
        }
        observer.onNext(reply.build());
        observer.onCompleted();
    }

    private static DataItem toDataItem(GhidraEngine.DataItemInfo d) {
        return DataItem.newBuilder()
                .setAddress(nullToEmpty(d.address()))
                .setDataType(nullToEmpty(d.dataType()))
                .setLength(d.length())
                .setValue(nullToEmpty(d.value()))
                .setIsPointer(d.pointer())
                .setPointerTarget(nullToEmpty(d.pointerTarget()))
                .setDefined(d.defined())
                .build();
    }

    @Override
    public void createProject(CreateProjectRequest request, StreamObserver<OpenProgramReply> responseObserver) {
        GhidraEngine.OpenResult r = engine.createProject(
                request.getBinaryPath(),
                request.getProjectLocation(),
                request.getProjectName(),
                toPlan(request));

        responseObserver.onNext(toReply(r));
        responseObserver.onCompleted();
    }

    private static GhidraEngine.ImportPlan toPlan(CreateProjectRequest request) {
        return new GhidraEngine.ImportPlan(
                request.getLanguageId(),
                request.getAnalyze(),
                request.getBaseAddress(),
                request.getEntryPoint(),
                request.getMemoryPlanList().stream()
                        .map(range -> new GhidraEngine.MemoryRange(
                                range.getName(),
                                range.getStart(),
                                range.getSize(),
                                range.hasFileOffset() ? range.getFileOffset() : null,
                                range.getPermissions(),
                                range.getVolatile()))
                        .toList(),
                request.getAnalyzerOptionsMap(),
                request.getCodeSeedsList(),
                request.getFunctionSeedsList().stream()
                        .map(seed -> new GhidraEngine.FunctionSeed(seed.getAddress(), seed.getName()))
                        .toList(),
                request.getPointerTablesList().stream()
                        .map(table -> new GhidraEngine.PointerTable(table.getAddress(), table.getCount()))
                        .toList(),
                toContext(request.getContextList()));
    }

    private static java.util.List<GhidraEngine.ContextValue> toContext(java.util.List<ContextValue> stated) {
        return stated.stream()
                .map(value -> new GhidraEngine.ContextValue(value.getRegister(), value.getValue(), value.getStart(), value.getEnd()))
                .toList();
    }

    private static OpenProgramReply toReply(GhidraEngine.OpenResult r) {
        OpenProgramReply.Builder reply = OpenProgramReply.newBuilder()
                .setSuccess(r.success())
                .setProgramName(nullToEmpty(r.programName()))
                .setLanguageId(nullToEmpty(r.languageId()))
                .setCompilerSpec(nullToEmpty(r.compilerSpec()))
                .setCreatedWith(nullToEmpty(r.createdWith()))
                .setImageBase(r.imageBase())
                .setFunctionCount(r.functionCount())
                .setAnalyzed(r.analyzed())
                .setFunctionsBeforeAnalysis(r.functionsBeforeAnalysis())
                .setRawImage(r.rawImage())
                .setInstructionCount(r.instructionCount())
                .setPathInProject(nullToEmpty(r.pathInProject()))
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.DisplacedBlock block : r.displacedBlocks()) {
            reply.addDisplacedBlocks(DisplacedBlock.newBuilder()
                    .setName(block.name())
                    .setAddress(block.address())
                    .setDefinedAddress(block.definedAddress()));
        }
        for (GhidraEngine.DisplacedEntryPoint entryPoint : r.displacedEntryPoints()) {
            reply.addDisplacedEntryPoints(DisplacedEntryPoint.newBuilder()
                    .setLabel(entryPoint.label())
                    .setAddress(entryPoint.address())
                    .setDefinedAddress(entryPoint.definedAddress()));
        }
        if (r.entry() != null) {
            reply.setEntry(PlacedEntry.newBuilder()
                    .setAddress(nullToEmpty(r.entry().address()))
                    .setStated(r.entry().stated())
                    .setDecoded(r.entry().decoded())
                    .setFunctionCreated(r.entry().functionCreated())
                    .build());
        }
        if (r.importReport() != null) {
            ImportReport.Builder report = ImportReport.newBuilder().addAllWarnings(r.importReport().warnings());
            for (GhidraEngine.AnalyzerOutcome analyzer : r.importReport().analyzers()) {
                report.addAnalyzers(AnalyzerOutcome.newBuilder()
                        .setName(analyzer.name())
                        .setEnabled(analyzer.enabled())
                        .setStatus(analyzer.status()));
            }
            for (GhidraEngine.SeedOutcome seed : r.importReport().seeds()) {
                report.addSeeds(seedOutcome(seed));
            }
            reply.setImportReport(report);
        }
        return reply.build();
    }

    @Override
    public void saveProgram(SaveProgramRequest request, StreamObserver<SaveProgramReply> responseObserver) {
        GhidraEngine.SaveResult r = engine.saveProgram();
        responseObserver.onNext(SaveProgramReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void closeProgram(CloseProgramRequest request, StreamObserver<AckReply> responseObserver) {
        engine.closeProgram();
        responseObserver.onNext(AckReply.newBuilder().setSuccess(true).build());
        responseObserver.onCompleted();
    }

    // The stream is the pass's life: it is answered once and left open, and gRPC tells its cancel handler when the client
    // goes, after this method has returned where it went since the turn came.
    @Override
    public void beginPass(BeginPassRequest request, StreamObserver<BeginPassReply> responseObserver) {
        ServerCallStreamObserver<BeginPassReply> stream = (ServerCallStreamObserver<BeginPassReply>) responseObserver;
        String pass = turn.begin();
        if (stream.isCancelled()) {
            turn.end(pass, () -> { });
            return;
        }
        stream.setOnCancelHandler(() -> turn.end(pass, () -> {
            passStream = null;
            engine.endPass(false);
        }));
        GhidraEngine.AckResult begun = GhidraEngine.AckResult.failure("");
        try {
            begun = engine.beginPass();
        } finally {
            if (!begun.success()) {
                turn.end(pass, () -> { });
            }
        }
        if (begun.success()) {
            passStream = stream;
            stream.onNext(BeginPassReply.newBuilder().setSuccess(true).setPass(pass).build());
            return;
        }
        stream.onNext(BeginPassReply.newBuilder().setError(nullToEmpty(begun.error())).build());
        stream.onCompleted();
    }

    @Override
    public void endPass(EndPassRequest request, StreamObserver<EndPassReply> responseObserver) {
        GhidraEngine.AckResult[] ended = new GhidraEngine.AckResult[1];
        boolean wasOpen = turn.end(request.getPass(), () -> {
            ServerCallStreamObserver<BeginPassReply> stream = passStream;
            passStream = null;
            try {
                ended[0] = engine.endPass(request.getKeep());
            } finally {
                stream.onCompleted();
            }
        });
        if (!wasOpen) {
            responseObserver.onError(PassTurnInterceptor.ended().asRuntimeException());
            return;
        }
        responseObserver.onNext(EndPassReply.newBuilder()
                .setSuccess(ended[0].success())
                .setError(nullToEmpty(ended[0].error()))
                .build());
        responseObserver.onCompleted();
    }

    @Override
    public void listComments(ListCommentsRequest request, StreamObserver<ListCommentsReply> responseObserver) {
        GhidraEngine.CommentsPage page = engine.listComments(request.getStart(), request.getEnd(), request.getLimit());
        ListCommentsReply.Builder reply = ListCommentsReply.newBuilder()
                .setSuccess(page.success())
                .setError(nullToEmpty(page.error()))
                .setNextStart(nullToEmpty(page.nextStart()));
        for (GhidraEngine.CommentsInfo c : page.comments()) {
            reply.addComments(AddressComments.newBuilder()
                    .setAddress(nullToEmpty(c.address()))
                    .setEol(nullToEmpty(c.eol()))
                    .setPre(nullToEmpty(c.pre()))
                    .setPost(nullToEmpty(c.post()))
                    .setPlate(nullToEmpty(c.plate()))
                    .setRepeatable(nullToEmpty(c.repeatable()))
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void getComments(CommentsRequest request, StreamObserver<CommentsReply> responseObserver) {
        GhidraEngine.CommentsResult r = engine.getComments(request.getAddress());
        CommentsReply.Builder reply = CommentsReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        if (r.comments() != null) {
            GhidraEngine.CommentsInfo c = r.comments();
            reply.setAddress(nullToEmpty(c.address()))
                    .setEol(nullToEmpty(c.eol()))
                    .setPre(nullToEmpty(c.pre()))
                    .setPost(nullToEmpty(c.post()))
                    .setPlate(nullToEmpty(c.plate()))
                    .setRepeatable(nullToEmpty(c.repeatable()));
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void setComment(SetCommentRequest request, StreamObserver<MarkupAckReply> responseObserver) {
        respondMarkupAck(
                engine.setComment(request.getAddress(), request.getType(), request.getComment()), responseObserver);
    }

    // A markup write answers with what it replaced; CloseProgram's plain ack has nothing to replace.
    private static void respondMarkupAck(
            GhidraEngine.MarkupAckResult r, StreamObserver<MarkupAckReply> observer) {
        observer.onNext(MarkupAckReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .setReplaced(nullToEmpty(r.replaced()))
                .build());
        observer.onCompleted();
    }

    @Override
    public void getBookmarks(BookmarksRequest request, StreamObserver<BookmarksReply> responseObserver) {
        GhidraEngine.BookmarksResult r = engine.getBookmarks(request.getAddress());
        BookmarksReply.Builder reply = BookmarksReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        for (GhidraEngine.BookmarkInfo b : r.bookmarks()) {
            reply.addBookmarks(Bookmark.newBuilder()
                    .setAddress(nullToEmpty(b.address()))
                    .setType(nullToEmpty(b.type()))
                    .setCategory(nullToEmpty(b.category()))
                    .setComment(nullToEmpty(b.comment()))
                    .build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    @Override
    public void setBookmark(SetBookmarkRequest request, StreamObserver<MarkupAckReply> responseObserver) {
        respondMarkupAck(engine.setBookmark(request.getAddress(), request.getType(),
                request.getCategory(), request.getComment()), responseObserver);
    }

    @Override
    public void getInstructionDetail(InstructionDetailRequest request,
                                     StreamObserver<InstructionDetailReply> responseObserver) {
        GhidraEngine.InstructionDetailResult r = engine.instructionDetail(request.getAddress());
        InstructionDetailReply.Builder reply = InstructionDetailReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()));
        if (r.instruction() != null) {
            GhidraEngine.InstructionDetailInfo d = r.instruction();
            InstructionDetail.Builder detail = InstructionDetail.newBuilder()
                    .setAddress(nullToEmpty(d.address()))
                    .setMnemonic(nullToEmpty(d.mnemonic()))
                    .setRepresentation(nullToEmpty(d.representation()))
                    .setRawBytes(ByteString.copyFrom(d.rawBytes()))
                    .setLength(d.length());
            for (GhidraEngine.OperandInfo o : d.operands()) {
                detail.addOperands(Operand.newBuilder()
                        .setIndex(o.index())
                        .setRepresentation(nullToEmpty(o.representation()))
                        .setType(nullToEmpty(o.type()))
                        .setRegister(nullToEmpty(o.register()))
                        .setHasScalar(o.hasScalar())
                        .setScalar(o.scalar())
                        .build());
            }
            for (GhidraEngine.PcodeOpInfo p : d.pcode()) {
                detail.addPcode(PcodeOp.newBuilder()
                        .setMnemonic(nullToEmpty(p.mnemonic()))
                        .setOutput(nullToEmpty(p.output()))
                        .addAllInputs(p.inputs())
                        .build());
            }
            reply.setInstruction(detail.build());
        }
        responseObserver.onNext(reply.build());
        responseObserver.onCompleted();
    }

    private static void respondAck(GhidraEngine.AckResult r, StreamObserver<AckReply> observer) {
        observer.onNext(AckReply.newBuilder()
                .setSuccess(r.success())
                .setError(nullToEmpty(r.error()))
                .build());
        observer.onCompleted();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    /** This server's own version, from the jar manifest (empty when run from a non-jar classpath). */
    private static String serverVersion() {
        String v = GhidraSharpServiceImpl.class.getPackage().getImplementationVersion();
        return v == null ? "" : v;
    }

    /** The resource a launcher can read with no JVM, in a class directory and in the jar alike. */
    static final String WIRE_REVISION_RESOURCE = "/wire-revision";

    // Read once, when the class loads: a build that lost the resource fails its start, where a constant beside
    // the file would go on answering a number the file no longer holds.
    private static final int WIRE_REVISION = readWireRevision();

    private static int readWireRevision() {
        try (java.io.InputStream in = GhidraSharpServiceImpl.class.getResourceAsStream(WIRE_REVISION_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("this server's classpath holds no " + WIRE_REVISION_RESOURCE);
            }
            return Integer.parseInt(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII).trim());
        } catch (java.io.IOException | NumberFormatException e) {
            throw new IllegalStateException(WIRE_REVISION_RESOURCE + " does not hold this server's wire revision", e);
        }
    }
}
