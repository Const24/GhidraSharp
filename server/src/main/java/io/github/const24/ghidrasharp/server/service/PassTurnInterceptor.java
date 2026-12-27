package io.github.const24.ghidrasharp.server.service;

import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.ForwardingServerCallListener;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.util.Set;

/** Gives each call its {@link PassTurn}, and refuses the calls that cannot be part of a pass (B78). */
final class PassTurnInterceptor implements ServerInterceptor {

    static final Metadata.Key<String> PASS = Metadata.Key.of("ghidrasharp-pass", Metadata.ASCII_STRING_MARSHALLER);

    /** The pass the running call belongs to, or empty: for a handler that takes its turns itself. */
    static final Context.Key<String> PASS_OF_CALL = Context.keyWithDefault("ghidrasharp-pass", "");

    // Ping waits for nobody. The next two are how a pass opens and ends, and a sweep takes a turn for each function.
    private static final Set<String> TAKES_ITS_OWN_TURN = Set.of("Ping", "BeginPass", "EndPass", "DecompileFunctions");

    // Each would end the pass's transaction, or does work that is not in it.
    private static final Set<String> REFUSED_IN_A_PASS =
            Set.of("SaveProgram", "OpenProgram", "CreateProject", "CloseProgram", "Analyze", "RunScript", "BeginPass");

    private static final Status NOT_IN_A_PASS = Status.FAILED_PRECONDITION.withDescription(
            "a pass is open, and this call cannot be part of one: keep the pass or roll it back first");

    private final PassTurn turn;

    PassTurnInterceptor(PassTurn turn) {
        this.turn = turn;
    }

    /** What a call of a pass that has ended is refused with. */
    static Status ended() {
        return Status.FAILED_PRECONDITION.withDescription("the pass this call belongs to has ended, so it did not run");
    }

    @Override
    public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers, ServerCallHandler<Q, R> next) {
        String stated = headers.get(PASS);
        String pass = stated == null ? "" : stated;
        String method = call.getMethodDescriptor().getBareMethodName();
        if (!pass.isEmpty() && REFUSED_IN_A_PASS.contains(method)) {
            call.close(turn.isOpen(pass) ? NOT_IN_A_PASS : ended(), new Metadata());
            return new ServerCall.Listener<>() {
            };
        }
        ServerCall.Listener<Q> listener = Contexts.interceptCall(Context.current().withValue(PASS_OF_CALL, pass), call, headers, next);
        return TAKES_ITS_OWN_TURN.contains(method) ? listener : new InItsTurn<>(listener, call, pass);
    }

    // A handler runs inside the half close, whole, so the turn is held for just as long.
    private final class InItsTurn<Q> extends ForwardingServerCallListener.SimpleForwardingServerCallListener<Q> {
        private final ServerCall<Q, ?> call;
        private final String pass;

        InItsTurn(ServerCall.Listener<Q> handler, ServerCall<Q, ?> call, String pass) {
            super(handler);
            this.call = call;
            this.pass = pass;
        }

        @Override
        public void onHalfClose() {
            if (!turn.enter(pass)) {
                call.close(ended(), new Metadata());
                return;
            }
            try {
                // Its caller can have left while it waited, and a close run for nobody takes what the pass kept with it.
                if (!call.isCancelled()) {
                    super.onHalfClose();
                }
            } finally {
                turn.leave();
            }
        }
    }
}
