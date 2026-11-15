package io.github.const24.ghidrasharp.server;

import io.github.const24.ghidrasharp.proto.DecompileFunctionsRequest;
import io.github.const24.ghidrasharp.proto.DecompileReply;
import io.github.const24.ghidrasharp.proto.GhidraSharpServiceGrpc;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DecompileResult;
import io.github.const24.ghidrasharp.server.service.GhidraSharpServiceImpl;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.ClientCallStreamObserver;
import io.grpc.stub.ClientResponseObserver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The decompile stream produces no faster than its consumer takes (B45). The in-process transport is ready
 * for exactly as many messages as the client has asked for, so the client here decides when the server may write.
 */
class DecompileStreamBackpressureTest {

    private static final int FUNCTIONS = 50;
    // Long enough for a producer that ignores readiness to run the whole sweep many times over.
    private static final long SETTLE_MS = 300;

    private final AtomicInteger taken = new AtomicInteger();
    private final CountDownLatch sweepReturned = new CountDownLatch(1);
    private ExecutorService handlers;
    private Server server;
    private ManagedChannel channel;

    /** Hands over FUNCTIONS results, counting each one the sink has taken. */
    private FakeEngine countingEngine() {
        return new FakeEngine() {
            @Override
            public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                                      BooleanSupplier canceled, Consumer<DecompileResult> sink) {
                try {
                    for (int i = 0; i < FUNCTIONS && !canceled.getAsBoolean(); i++) {
                        sink.accept(new DecompileResult(true, "c", "void f(void)", String.format("%08x", i), ""));
                        taken.incrementAndGet();
                    }
                } finally {
                    sweepReturned.countDown();
                }
            }
        };
    }

    private void start(FakeEngine engine) throws Exception {
        // Not the direct executor the other service tests use: the handler waits for the client to read,
        // and on the client's own thread that wait would never end.
        handlers = Executors.newCachedThreadPool();
        String name = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(name).executor(handlers)
                .addService(GhidraSharpServiceImpl.definition(engine))
                .build().start();
        channel = InProcessChannelBuilder.forName(name).build();
    }

    @AfterEach
    void stop() {
        channel.shutdownNow();
        server.shutdownNow();
        handlers.shutdownNow();
    }

    @Test
    void a_client_that_reads_gets_every_result_in_order() throws Exception {
        start(new FakeEngine());
        Iterator<DecompileReply> it = GhidraSharpServiceGrpc.newBlockingStub(channel)
                .decompileFunctions(DecompileFunctionsRequest.newBuilder().setAll(true).build());
        List<DecompileReply> all = new ArrayList<>();
        it.forEachRemaining(all::add);
        assertEquals(2, all.size());
        assertEquals("00001000", all.get(0).getEntryAddress());
        assertEquals("00002000", all.get(1).getEntryAddress());
    }

    @Test
    void the_sweep_hands_over_a_result_only_when_the_client_can_take_it() throws Exception {
        start(countingEngine());
        PacedClient client = open();
        client.call.request(1);
        assertTrue(client.received(1), "the first reply did not arrive");

        Thread.sleep(SETTLE_MS);
        // One on the wire and one in hand, waiting; without the wait every one of them is taken at once.
        assertTrue(taken.get() <= 2, "the engine handed over " + taken.get() + " results to a client that asked for 1");

        client.call.request(FUNCTIONS);
        assertTrue(client.completed.await(10, TimeUnit.SECONDS), "the stream did not complete once the client read on");
        assertEquals(FUNCTIONS, client.replies.get());
    }

    @Test
    void a_client_that_leaves_ends_a_sweep_that_waits_on_it() throws Exception {
        start(countingEngine());
        PacedClient client = open();
        client.call.request(1);
        assertTrue(client.received(1), "the first reply did not arrive");

        client.call.cancel("the client left", null);

        assertTrue(sweepReturned.await(10, TimeUnit.SECONDS), "the sweep still waits on a client that left");
        assertTrue(taken.get() < FUNCTIONS, "the sweep ran to its end: " + taken.get());
    }

    // No shipped path interrupts a handler, and an executor that did would otherwise end the stream as if it were whole.
    @Test
    void a_sweep_cut_short_by_an_interrupt_ends_with_a_failure_that_names_no_function() throws Exception {
        start(new FakeEngine() {
            @Override
            public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                                      BooleanSupplier canceled, Consumer<DecompileResult> sink) {
                for (int i = 0; i < FUNCTIONS && !canceled.getAsBoolean(); i++) {
                    sink.accept(new DecompileResult(true, "c", "void f(void)", String.format("%08x", i), ""));
                    if (i == 1) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        });
        List<DecompileReply> all = new ArrayList<>();
        GhidraSharpServiceGrpc.newBlockingStub(channel)
                .decompileFunctions(DecompileFunctionsRequest.newBuilder().setAll(true).build())
                .forEachRemaining(all::add);

        assertEquals(3, all.size());
        DecompileReply last = all.get(2);
        assertFalse(last.getSuccess());
        assertEquals("", last.getEntryAddress());
        assertTrue(last.getError().contains("interrupted"), last.getError());
    }

    @Test
    void an_interrupt_while_the_sweep_waits_for_its_reader_ends_the_same_way() throws Exception {
        AtomicReference<Thread> handler = new AtomicReference<>();
        start(new FakeEngine() {
            @Override
            public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                                      BooleanSupplier canceled, Consumer<DecompileResult> sink) {
                handler.set(Thread.currentThread());
                countingEngine().decompileMany(addresses, all, timeoutSeconds, canceled, sink);
            }
        });
        PacedClient client = open();
        client.call.request(1);
        assertTrue(client.received(1), "the first reply did not arrive");
        Thread.sleep(SETTLE_MS);

        handler.get().interrupt();
        assertTrue(sweepReturned.await(10, TimeUnit.SECONDS), "the sweep still waits after the interrupt");
        client.call.request(FUNCTIONS);

        assertTrue(client.completed.await(10, TimeUnit.SECONDS), "the stream did not complete");
        assertTrue(client.replies.get() < FUNCTIONS, "the sweep ran to its end: " + client.replies.get());
        assertFalse(client.last.get().getSuccess(), "the stream ended as whole with functions missing");
        assertEquals("", client.last.get().getEntryAddress());
    }

    // No check of the sweep's own follows its last row, so only the sink can say that row was never handed over.
    @Test
    void an_interrupt_while_the_last_row_waits_for_its_reader_ends_with_the_failure_and_not_the_row() throws Exception {
        int rows = 2;
        AtomicReference<Thread> handler = new AtomicReference<>();
        CountDownLatch atLastRow = new CountDownLatch(1);
        start(new FakeEngine() {
            @Override
            public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                                      BooleanSupplier canceled, Consumer<DecompileResult> sink) {
                handler.set(Thread.currentThread());
                try {
                    for (int i = 0; i < rows && !canceled.getAsBoolean(); i++) {
                        if (i == rows - 1) {
                            atLastRow.countDown();
                        }
                        sink.accept(new DecompileResult(true, "c", "void f(void)", String.format("%08x", i), ""));
                    }
                } finally {
                    sweepReturned.countDown();
                }
            }
        });
        PacedClient client = open();
        client.call.request(rows - 1);
        assertTrue(client.received(rows - 1), "the rows before the last did not arrive");
        assertTrue(atLastRow.await(10, TimeUnit.SECONDS), "the sweep did not reach its last row");
        Thread.sleep(SETTLE_MS);
        assertEquals(1, sweepReturned.getCount(), "the last row went to a client that had not asked for it");

        handler.get().interrupt();
        assertTrue(sweepReturned.await(10, TimeUnit.SECONDS), "the sweep still waits after the interrupt");
        client.call.request(rows + 1);

        assertTrue(client.completed.await(10, TimeUnit.SECONDS), "the stream did not complete");
        // The rows before the last, then the failure.
        assertEquals(rows, client.replies.get());
        assertFalse(client.last.get().getSuccess(), "the stream ended as whole without its last row");
        assertEquals("", client.last.get().getEntryAddress());
        assertTrue(client.last.get().getError().contains("interrupted"), client.last.get().getError());
    }

    private PacedClient open() {
        PacedClient client = new PacedClient();
        GhidraSharpServiceGrpc.newStub(channel)
                .decompileFunctions(DecompileFunctionsRequest.newBuilder().setAll(true).build(), client);
        return client;
    }

    /** Asks for replies only when the test says so. */
    private static final class PacedClient implements ClientResponseObserver<DecompileFunctionsRequest, DecompileReply> {
        final AtomicInteger replies = new AtomicInteger();
        final CountDownLatch completed = new CountDownLatch(1);
        final AtomicReference<DecompileReply> last = new AtomicReference<>();
        ClientCallStreamObserver<DecompileFunctionsRequest> call;

        @Override
        public void beforeStart(ClientCallStreamObserver<DecompileFunctionsRequest> requestStream) {
            call = requestStream;
            requestStream.disableAutoRequestWithInitial(0);
        }

        @Override
        public void onNext(DecompileReply reply) {
            last.set(reply);
            replies.incrementAndGet();
        }

        @Override
        public void onError(Throwable t) {
        }

        @Override
        public void onCompleted() {
            completed.countDown();
        }

        boolean received(int count) throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (replies.get() < count && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            return replies.get() >= count;
        }
    }
}
