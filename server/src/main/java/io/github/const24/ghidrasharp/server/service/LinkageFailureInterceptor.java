package io.github.const24.ghidrasharp.server.service;

import io.grpc.ForwardingServerCallListener;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

/**
 * A Ghidra jar that is missing, or from another version, throws a LinkageError out of whichever call first
 * needs it. That is no Exception, so no handler catches it, and gRPC alone reports a bare UNKNOWN with no
 * description. One out of a script's own run never reaches here: the engine returns it as the script's failure.
 */
final class LinkageFailureInterceptor implements ServerInterceptor {
    @Override
    public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers, ServerCallHandler<Q, R> next) {
        return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(next.startCall(call, headers)) {
            @Override
            public void onHalfClose() {
                try {
                    super.onHalfClose();
                } catch (LinkageError e) {
                    call.close(Status.INTERNAL.withDescription(
                            "This server and the Ghidra install GHIDRA_INSTALL_DIR names do not fit together: " + e), new Metadata());
                }
            }
        };
    }
}
