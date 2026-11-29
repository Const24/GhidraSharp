package io.github.const24.ghidrasharp.server;

import io.github.const24.ghidrasharp.server.engine.GhidraEngine;
import io.github.const24.ghidrasharp.server.engine.GhidraLibraryEngine;
import io.github.const24.ghidrasharp.server.engine.StubEngine;
import io.github.const24.ghidrasharp.server.service.GhidraSharpServiceImpl;
import io.grpc.Server;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.TimeUnit;

/**
 * Entry point: starts the gRPC server that fronts a {@link GhidraEngine}.
 *
 * <p>The engine defaults to {@link GhidraLibraryEngine} (Ghidra-as-library); set
 * {@code GHIDRASHARP_ENGINE=stub} to run the transport-only {@link StubEngine}.
 *
 * <p>The server binds <b>loopback only</b>: it is unauthenticated and exposes
 * RunScript (arbitrary GhidraScript) plus file/memory access, so it must never be
 * reachable off the host.
 */
public final class GhidraSharpServer {

    private static final int DEFAULT_PORT = 50080;
    private static final int MAX_MESSAGE_BYTES = 256 * 1024 * 1024;
    private static final int SHUTDOWN_GRACE_SECONDS = 10;

    public static void main(String[] args) throws IOException, InterruptedException {
        // A client that started this with its classpath in one jar waits for this line before the one below: a
        // server that listens without it left java.class.path naming that jar, and its Ghidra finds no class.
        String classPathTaken = LaunchClassPath.expandProperty();
        if (classPathTaken != null) {
            System.out.println(classPathTaken);
        }
        int port = resolvePort();
        GhidraEngine engine = resolveEngine();

        Server server = NettyServerBuilder
                .forAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
                .maxInboundMessageSize(MAX_MESSAGE_BYTES)
                .addService(GhidraSharpServiceImpl.definition(engine))
                .build()
                .start();

        // The client that spawned this reads the port from this line, which is what tells it the listener is
        // its own child and not whoever else holds that port. GHIDRASHARP_PORT=0 takes any free one.
        System.out.println("[GhidraSharpServer] listening on 127.0.0.1:" + server.getPort() + " (engine=" + engine.name() + ")");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> shutdown(server, engine), "grpc-shutdown"));
        server.awaitTermination();
    }

    /**
     * Drain, then close the program. {@code shutdown()} alone only <em>initiates</em>: the JVM halts as
     * soon as the hooks return, killing in-flight calls mid-transaction and leaving the program's
     * on-disk lock to be reclaimed by the next opener rather than released now. Closing the engine also
     * waits out an in-flight call, since it takes the same lock; of a decompile sweep, which takes the lock
     * a function at a time, it waits out the function being decompiled, and the sweep ends there (B45).
     */
    private static void shutdown(Server server, GhidraEngine engine) {
        server.shutdown();
        try {
            server.awaitTermination(SHUTDOWN_GRACE_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        try {
            engine.closeProgram();
        } catch (RuntimeException e) {
            System.err.println("[GhidraSharpServer] close on shutdown failed: " + e);
        }
    }

    private static GhidraEngine resolveEngine() {
        String which = System.getenv("GHIDRASHARP_ENGINE");
        if (which != null && which.trim().equalsIgnoreCase("stub")) {
            return new StubEngine();
        }
        return new GhidraLibraryEngine();
    }

    private static int resolvePort() {
        String env = System.getenv("GHIDRASHARP_PORT");
        if (env != null && !env.isBlank()) {
            try {
                return Integer.parseInt(env.trim());
            } catch (NumberFormatException ignored) {
                System.err.println("[GhidraSharpServer] bad GHIDRASHARP_PORT='" + env + "', using " + DEFAULT_PORT);
            }
        }
        return DEFAULT_PORT;
    }

    private GhidraSharpServer() {
    }
}
