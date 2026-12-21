package com.ccs.mint.plugin;

/**
 * Bounded lifetime of one isolated worker call: one use, one request, exactly two descriptors,
 * one accepted answer, one deadline.
 *
 * <p>The client is main-thread plumbing (bind, Parcel, descriptor handles). Every rule that makes
 * the call bounded lives here instead, so a plain JVM test asserts the bounds — a dropped guard
 * fails there without a device. The rules are deliberately structural rather than advisory:
 *
 * <ul>
 *   <li>the call can be started once and ends once; the first terminal reason wins, so a late
 *       result, a late death and a late timeout cannot overwrite the reason the user saw;</li>
 *   <li>the deadline is armed at most once and always disarmed when the call ends, so no wait is
 *       unbounded and no timeout fires into a finished call;</li>
 *   <li>the handshake is accepted only from a different UID <em>and</em> a different PID, with the
 *       matching protocol version and no trailing bytes;</li>
 *   <li>exactly {@link #DESCRIPTORS} descriptors are accepted — never one, never three — and the
 *       request may only be sent once both slots are filled;</li>
 *   <li>exactly one response is accepted; a second one is refused;</li>
 *   <li>the owner is notified once, from the transition itself, so no path — the deadline above all —
 *       can end a call without the caller tearing the worker down;</li>
 *   <li>after the call ended, a handshake, descriptor or send that arrives late cannot restart it.</li>
 * </ul>
 *
 * <p>The deadline bounds the <em>wait</em>. It is not a CPU or RAM quota: nothing measures the
 * worker, and a worker that outlives the deadline is reported as a disconnect.
 *
 * <p>Methods are {@code synchronized} because the client reaches them from the main thread, from
 * the handshake thread and from the Binder thread that carries the result.
 */
final class SandboxCall {

    /** Both sides of the exchange: the original binary and the bounded plugin copy. */
    static final int DESCRIPTORS = 2;

    /** Where the deadline lives; the client backs it with the main {@code Handler}. */
    interface Deadline {
        void schedule(Runnable runnable, long delayMs);

        void cancel(Runnable runnable);
    }

    /** Terminal outcome. {@link #NONE} is the only non-terminal value. */
    enum End {
        NONE,
        DONE,
        CANCELLED,
        TIMED_OUT,
        SERVICE_DIED,
        BINDING_DIED,
        NO_BINDING,
        REJECTED,
        UNAVAILABLE,
        UNSUPPORTED
    }

    static final long MIN_TIMEOUT_MS = 100, MAX_TIMEOUT_MS = 120000;

    private final Deadline deadline;
    /** Notified once when the call ends, so the owner tears down without repeating every call site. */
    private final Runnable afterEnd;
    private final long timeoutMs;
    private final int selfUid, selfPid;
    private final Runnable onTimeout = this::timeout;

    private End end = End.NONE;
    private String reason = "";
    private boolean success, started, armed, answered;
    private int accepted, uid = -1, pid = -1;

    SandboxCall(long timeoutMs, int selfUid, int selfPid, Deadline deadline, Runnable afterEnd) {
        if (deadline == null) throw new IllegalArgumentException("Missing deadline");
        if (timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS)
            throw new IllegalArgumentException("Isolated deadline must be " + MIN_TIMEOUT_MS + ".." + MAX_TIMEOUT_MS + " ms");
        this.timeoutMs = timeoutMs; this.selfUid = selfUid; this.selfPid = selfPid; this.deadline = deadline;
        this.afterEnd = afterEnd;
    }

    /** Takes the single use. False for a second start or a call that already ended. */
    synchronized boolean start() {
        if (started || end != End.NONE) return false;
        started = true;
        return true;
    }

    /** Arms the deadline once. False when the call already ended or was already armed. */
    synchronized boolean arm() {
        if (armed || end != End.NONE) return false;
        armed = true; deadline.schedule(onTimeout, timeoutMs);
        return true;
    }

    synchronized boolean running() { return end == End.NONE; }

    synchronized boolean ended() { return end != End.NONE; }

    synchronized End end() { return end; }

    synchronized boolean succeeded() { return end == End.DONE && success; }

    synchronized String reason() { return reason; }

    synchronized long timeoutMs() { return timeoutMs; }

    /** Worker UID once the handshake was accepted, otherwise -1. */
    synchronized int uid() { return uid; }

    /** Worker PID once the handshake was accepted, otherwise -1. */
    synchronized int pid() { return pid; }

    /**
     * Accepts the worker handshake. The peer must be a different UID <em>and</em> a different PID:
     * a same-process peer means the platform silently bound the service in-process, which is a
     * different trust boundary.
     */
    synchronized boolean handshake(int version, int peerUid, int peerPid, int trailing) {
        if (end != End.NONE) return false;
        if (version != SandboxProtocol.VERSION) { stop(End.REJECTED, "Invalid worker handshake"); return false; }
        if (peerUid < 0 || peerUid == selfUid || peerPid <= 0 || peerPid == selfPid) {
            stop(End.REJECTED, "Plugin worker is not a separate isolated process");
            return false;
        }
        if (trailing != 0) { stop(End.REJECTED, "Invalid worker handshake"); return false; }
        uid = peerUid; pid = peerPid;
        return true;
    }

    /** Fills one descriptor slot. False when the call already holds {@link #DESCRIPTORS} of them. */
    synchronized boolean descriptor() {
        if (end != End.NONE || accepted >= DESCRIPTORS) return false;
        ++accepted;
        return true;
    }

    /** The request may only leave once both descriptor slots are filled. */
    synchronized boolean sending() { return end == End.NONE && accepted == DESCRIPTORS; }

    /**
     * Claims the single response slot before it is parsed, so a second result never reaches the
     * caller even if the first one turns out to be malformed.
     */
    synchronized boolean claimResponse() {
        if (end != End.NONE || answered) return false;
        answered = true;
        return true;
    }

    /** Ends the call with the claimed response. False when something else ended it first. */
    synchronized boolean complete(boolean ok, String text) {
        if (end != End.NONE) return false;
        success = ok;
        return stop(End.DONE, text == null ? "" : text);
    }

    synchronized boolean cancel() { return stop(End.CANCELLED, "Isolated plugin cancelled"); }

    synchronized boolean timeout() { return stop(End.TIMED_OUT, "Isolated plugin timed out; worker disconnected"); }

    synchronized boolean serviceDied() { return stop(End.SERVICE_DIED, "Isolated plugin worker exited or crashed"); }

    synchronized boolean bindingDied() { return stop(End.BINDING_DIED, "Isolated plugin binding died"); }

    synchronized boolean noBinding() { return stop(End.NO_BINDING, "Platform did not provide an isolated worker"); }

    synchronized boolean unsupported() { return stop(End.UNSUPPORTED, "Isolated native commands require Android 10 or newer"); }

    /** Fails with the caller's own sentence; it already names what could not be done. */
    synchronized boolean fail(String sentence) { return stop(End.UNAVAILABLE, sentence); }

    /** First terminal reason wins: a later death cannot replace the cancellation the user saw. */
    private boolean stop(End kind, String text) {
        if (end != End.NONE) return false;
        end = kind; reason = text;
        if (armed) { armed = false; deadline.cancel(onTimeout); }
        // Fired from inside the transition, so even the deadline runnable cannot end a call silently.
        if (afterEnd != null) afterEnd.run();
        return true;
    }
}
