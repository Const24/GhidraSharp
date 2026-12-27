package io.github.const24.ghidrasharp.server;

import io.github.const24.ghidrasharp.proto.BeginPassRequest;
import io.github.const24.ghidrasharp.proto.CloseProgramRequest;
import io.github.const24.ghidrasharp.proto.DecompileFunctionsRequest;
import io.github.const24.ghidrasharp.proto.EndPassRequest;
import io.github.const24.ghidrasharp.proto.GhidraSharpServiceGrpc;
import io.github.const24.ghidrasharp.proto.GhidraSharpServiceGrpc.GhidraSharpServiceStub;
import io.github.const24.ghidrasharp.proto.RenameSymbolRequest;
import io.github.const24.ghidrasharp.server.service.GhidraSharpServiceImpl;
import io.grpc.Context;
import io.grpc.ForwardingServerCallListener;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A call canceled while it waits for a pass to end does not reach the engine (B78). Over the transport the server ships
 * with, and with a thread for each handler: the waiting call holds its own, and the cancel arrives beside it.
 */
class CanceledBehindAPassTest {

    private static final Duration PATIENCE = Duration.ofSeconds(10);

    /** What reached the engine, in order. */
    private final List<String> reached = Collections.synchronizedList(new ArrayList<>());

    private final FakeEngine engine = new FakeEngine() {
        @Override
        public AckResult beginPass() {
            reached.add("begin");
            return super.beginPass();
        }

        @Override
        public AckResult endPass(boolean keep) {
            reached.add(keep ? "keep" : "roll back");
            return super.endPass(keep);
        }

        @Override
        public void closeProgram() {
            reached.add("close");
        }

        @Override
        public RenameResult renameSymbol(String address, String oldName, String newName) {
            reached.add("rename");
            return super.renameSymbol(address, oldName, newName);
        }

        @Override
        public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                                  BooleanSupplier canceled, Consumer<DecompileResult> sink) {
            reached.add("sweep");
        }
    };

    private ExecutorService handlers;
    private Server server;
    private ManagedChannel channel;
    private volatile Served latest;

    /** A call as the server has it. */
    private static final class Served {
        final ServerCall<?, ?> call;
        final CountDownLatch through = new CountDownLatch(1);
        volatile Thread handler;

        Served(ServerCall<?, ?> call) {
            this.call = call;
        }

        boolean waitsForItsTurn() {
            return handler != null
                    && Arrays.stream(handler.getStackTrace()).anyMatch(frame -> frame.getClassName().endsWith(".PassTurn"));
        }
    }

    /** Outside the service's own interceptors, so what it sees of a call holds the wait for the turn. */
    private final ServerInterceptor watch = new ServerInterceptor() {
        @Override
        public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers, ServerCallHandler<Q, R> next) {
            Served served = new Served(call);
            latest = served;
            return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(next.startCall(call, headers)) {
                @Override
                public void onHalfClose() {
                    served.handler = Thread.currentThread();
                    try {
                        super.onHalfClose();
                    } finally {
                        served.through.countDown();
                    }
                }
            };
        }
    };

    @BeforeEach
    void start() throws Exception {
        handlers = Executors.newCachedThreadPool();
        server = NettyServerBuilder.forAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).executor(handlers)
                .addService(ServerInterceptors.intercept(GhidraSharpServiceImpl.definition(engine), watch))
                .build().start();
        channel = NettyChannelBuilder.forAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getPort()))
                .usePlaintext().build();
    }

    @AfterEach
    void stop() {
        channel.shutdownNow();
        server.shutdownNow();
        handlers.shutdownNow();
    }

    // Run for a caller who has left, a close would take the unsaved edits of whoever kept the pass with it.
    @Test
    void a_close_canceled_while_it_waits_behind_a_pass_does_not_reach_the_engine() throws Exception {
        behindAKeptPass(true, stub -> stub.closeProgram(CloseProgramRequest.getDefaultInstance(), unread()));

        assertEquals(List.of("begin", "keep"), reached);
    }

    @Test
    void a_write_canceled_while_it_waits_behind_a_pass_does_not_reach_the_engine() throws Exception {
        behindAKeptPass(true, stub -> stub.renameSymbol(
                RenameSymbolRequest.newBuilder().setAddress("0x1000").setNewName("late").build(), unread()));

        assertEquals(List.of("begin", "keep"), reached);
    }

    @Test
    void a_close_nobody_canceled_reaches_the_engine_once_and_after_the_pass() throws Exception {
        behindAKeptPass(false, stub -> stub.closeProgram(CloseProgramRequest.getDefaultInstance(), unread()));

        assertEquals(List.of("begin", "keep", "close"), reached);
    }

    @Test
    void the_turn_is_free_behind_a_canceled_call() throws Exception {
        behindAKeptPass(true, stub -> stub.closeProgram(CloseProgramRequest.getDefaultInstance(), unread()));

        assertTimeoutPreemptively(PATIENCE, () -> keep(begin()));
    }

    // The two that take their turns themselves.
    @Test
    void a_sweep_canceled_while_it_waits_behind_a_pass_does_not_reach_the_engine() throws Exception {
        behindAKeptPass(true, stub -> stub.decompileFunctions(DecompileFunctionsRequest.newBuilder().setAll(true).build(), unread()));

        assertEquals(List.of("begin", "keep"), reached);
        assertTimeoutPreemptively(PATIENCE, () -> keep(begin()));
    }

    @Test
    void a_begin_canceled_while_it_waits_behind_a_pass_does_not_reach_the_engine() throws Exception {
        behindAKeptPass(true, stub -> stub.beginPass(BeginPassRequest.getDefaultInstance(), unread()));

        assertEquals(List.of("begin", "keep"), reached);
        assertTimeoutPreemptively(PATIENCE, () -> keep(begin()));
    }

    /** Sends a call of no pass while one is open, cancels it if asked to, keeps the pass and sees the server through with the call. */
    private void behindAKeptPass(boolean cancel, Consumer<GhidraSharpServiceStub> send) throws Exception {
        String pass = begin();
        Served before = latest;
        Context.CancellableContext caller = Context.current().withCancellation();
        caller.run(() -> send.accept(GhidraSharpServiceGrpc.newStub(channel)));
        until("the call did not wait for the pass", () -> latest != before && latest.waitsForItsTurn());
        Served waiting = latest;
        if (cancel) {
            caller.cancel(null);
            until("the server did not hear of the cancel", waiting.call::isCancelled);
        }
        assertEquals(List.of("begin"), reached);

        keep(pass);

        assertTrue(waiting.through.await(PATIENCE.toSeconds(), TimeUnit.SECONDS), "the call still waits after the pass has ended");
    }

    private String begin() {
        return GhidraSharpServiceGrpc.newBlockingStub(channel).beginPass(BeginPassRequest.getDefaultInstance()).next().getPass();
    }

    private void keep(String pass) {
        assertTrue(GhidraSharpServiceGrpc.newBlockingStub(channel)
                .endPass(EndPassRequest.newBuilder().setPass(pass).setKeep(true).build()).getSuccess());
    }

    private static void until(String otherwise, BooleanSupplier holds) throws InterruptedException {
        long deadline = System.nanoTime() + PATIENCE.toNanos();
        while (!holds.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, otherwise);
            Thread.sleep(5);
        }
    }

    private static <T> StreamObserver<T> unread() {
        return new StreamObserver<>() {
            @Override
            public void onNext(T reply) {
            }

            @Override
            public void onError(Throwable t) {
            }

            @Override
            public void onCompleted() {
            }
        };
    }
}
