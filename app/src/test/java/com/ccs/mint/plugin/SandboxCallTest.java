package com.ccs.mint.plugin;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

/**
 * The client-side bounds of one isolated call, on the JVM.
 *
 * <p>{@link SandboxCall} is the deliberate part of {@code SandboxPluginClient}: one use, two
 * descriptors, one answer, one deadline, first reason wins. Each rule is paired with the case that
 * used to be silent — a second start, a third descriptor, a second result, a same-process peer, a
 * result that arrives after the deadline — so a dropped guard fails here instead of on a device.
 * The device half (real Parcel, real UID/PID, real process death) is
 * {@code NativePluginSandboxTest}, which cannot run on this host.
 */
public final class SandboxCallTest {

    private static final int SELF_UID = 10123, SELF_PID = 4242, PEER_UID = 10124, PEER_PID = 4343;

    /** Records the deadline instead of posting it; {@link #fire()} runs what the client would. */
    private static final class FakeDeadline implements SandboxCall.Deadline {
        final List<Runnable> scheduled = new ArrayList<>();
        int cancelled;

        @Override public void schedule(Runnable runnable, long delayMs) { scheduled.add(runnable); }

        @Override public void cancel(Runnable runnable) { ++cancelled; assertTrue(scheduled.remove(runnable)); }

        void fire() {
            assertFalse("deadline already disarmed", scheduled.isEmpty());
            scheduled.get(0).run();
            scheduled.clear();
        }
    }

    private final FakeDeadline deadline = new FakeDeadline();
    /** What the client would do on a terminal transition; it must happen exactly once. */
    private final List<String> ends = new ArrayList<>();

    private SandboxCall call(long timeoutMs) {
        return new SandboxCall(timeoutMs, SELF_UID, SELF_PID, deadline, () -> ends.add("end"));
    }

    private SandboxCall armed() {
        SandboxCall call = call(60000);
        assertTrue(call.start());
        assertTrue(call.arm());
        return call;
    }

    @Test public void deadlineStaysInsideTheDocumentedBound() {
        assertEquals(100, call(100).timeoutMs());
        assertEquals(120000, call(120000).timeoutMs());
        assertThrows(IllegalArgumentException.class, () -> call(99));
        assertThrows(IllegalArgumentException.class, () -> call(120001));
        assertThrows(IllegalArgumentException.class, () -> new SandboxCall(60000, SELF_UID, SELF_PID, null, null));
    }

    @Test public void theCallCanOnlyBeStartedOnce() {
        SandboxCall call = call(60000);
        assertTrue(call.start());
        assertFalse("a second start re-uses one worker", call.start());
        assertFalse(call.ended());
        assertTrue(call.cancel());
        assertFalse("a finished call cannot restart", call.start());
    }

    @Test public void theDeadlineIsArmedOnceAndDisarmedWhenTheCallEnds() {
        SandboxCall call = armed();
        assertEquals(1, deadline.scheduled.size());
        assertFalse("a second arm would double the deadline", call.arm());
        assertEquals(1, deadline.scheduled.size());

        assertTrue(call.cancel());
        assertEquals(1, deadline.cancelled);
        assertTrue(deadline.scheduled.isEmpty());
        assertFalse("an ended call cannot be armed", call.arm());
    }

    @Test public void aFiredDeadlineEndsTheWaitNotifiesTheOwnerAndDropsAPendingResult() {
        SandboxCall call = armed();
        assertTrue("a running call has not notified anyone", ends.isEmpty());
        deadline.fire();
        assertEquals("the owner has to tear down on a timeout", 1, ends.size());
        assertEquals(SandboxCall.End.TIMED_OUT, call.end());
        assertTrue(call.reason().contains("timed out"));
        assertEquals(1, deadline.cancelled);
        assertFalse("the timeout must not stay armed", call.running());

        assertFalse("a result after the deadline is not a success", call.claimResponse());
        assertFalse(call.succeeded());
        assertFalse(call.serviceDied());
        assertEquals("a late death must not tear down twice", 1, ends.size());
    }

    @Test public void everyTerminalPathDisarmsTheDeadline() {
        for (String path : new String[] {"cancel", "timeout", "serviceDied", "bindingDied", "noBinding", "unsupported", "fail"}) {
            FakeDeadline probe = new FakeDeadline();
            List<String> tears = new ArrayList<>();
            SandboxCall call = new SandboxCall(60000, SELF_UID, SELF_PID, probe, () -> tears.add("end"));
            assertTrue(call.start());
            assertTrue(call.arm());
            switch (path) {
                case "cancel" -> assertTrue(call.cancel());
                case "timeout" -> assertTrue(call.timeout());
                case "serviceDied" -> assertTrue(call.serviceDied());
                case "bindingDied" -> assertTrue(call.bindingDied());
                case "noBinding" -> assertTrue(call.noBinding());
                case "unsupported" -> assertTrue(call.unsupported());
                default -> assertTrue(call.fail("Cannot bind isolated plugin worker"));
            }
            assertTrue(path, call.ended());
            assertEquals(path + " left the deadline armed", 1, probe.cancelled);
            assertEquals(path + " notified the owner " + tears.size() + " times", 1, tears.size());
        }
    }

    @Test public void theFirstReasonWins_soALateDeathCannotRewriteACancellation() {
        SandboxCall call = armed();
        assertTrue(call.cancel());
        assertEquals("Isolated plugin cancelled", call.reason());
        assertFalse(call.serviceDied());
        assertFalse(call.timeout());
        assertFalse(call.fail("Isolated worker unavailable: late"));
        assertFalse(call.complete(true, "late output"));
        assertEquals(SandboxCall.End.CANCELLED, call.end());
        assertEquals("Isolated plugin cancelled", call.reason());
        assertFalse("a cancelled call is not a success", call.succeeded());
    }

    @Test public void thePeerMustBeADifferentUidAndADifferentPid() {
        SandboxCall sameUid = armed();
        assertTrue(sameUid.handshake(SandboxProtocol.VERSION, SELF_UID, PEER_PID, 0) == false);
        assertEquals(SandboxCall.End.REJECTED, sameUid.end());
        assertTrue(sameUid.reason().contains("not a separate isolated process"));
        assertEquals(-1, sameUid.uid());

        for (int[] peer : new int[][] {{PEER_UID, SELF_PID}, {-1, PEER_PID}, {PEER_UID, 0}, {PEER_UID, -3}}) {
            SandboxCall call = armed();
            assertFalse(call.handshake(SandboxProtocol.VERSION, peer[0], peer[1], 0));
            assertEquals(SandboxCall.End.REJECTED, call.end());
        }

        SandboxCall good = armed();
        assertTrue(good.handshake(SandboxProtocol.VERSION, PEER_UID, PEER_PID, 0));
        assertEquals(PEER_UID, good.uid());
        assertEquals(PEER_PID, good.pid());
        assertTrue(good.running());
    }

    @Test public void theHandshakeRejectsAVersionMismatchAndTrailingBytes() {
        SandboxCall version = armed();
        assertFalse(version.handshake(SandboxProtocol.VERSION + 1, PEER_UID, PEER_PID, 0));
        assertEquals(SandboxCall.End.REJECTED, version.end());
        assertTrue(version.reason().contains("handshake"));

        SandboxCall trailing = armed();
        assertFalse("an extra reply field is a different protocol", trailing.handshake(SandboxProtocol.VERSION, PEER_UID, PEER_PID, 4));
        assertEquals(SandboxCall.End.REJECTED, trailing.end());
    }

    @Test public void exactlyTwoDescriptorsFitAndNeverAThird() {
        SandboxCall call = armed();
        assertFalse("nothing may be sent before the first descriptor", call.sending());
        assertTrue(call.descriptor());
        assertFalse("one descriptor is not a request", call.sending());
        assertTrue(call.descriptor());
        assertTrue(call.sending());
        assertFalse("a third descriptor is refused", call.descriptor());
        assertTrue("a refused third must not close the request", call.sending());
    }

    @Test public void onlyOneResponseIsAccepted() {
        SandboxCall call = armed();
        assertTrue(call.claimResponse());
        assertFalse("a repeated result cannot reach the caller", call.claimResponse());
        assertTrue(call.complete(true, "output"));
        assertEquals(SandboxCall.End.DONE, call.end());
        assertTrue(call.succeeded());
        assertEquals("output", call.reason());
        assertFalse(call.complete(false, "second answer"));
        assertTrue("the first answer stands", call.succeeded());
    }

    @Test public void pastTheEndNoProgressCallsRestartTheCall() {
        SandboxCall call = armed();
        assertTrue(call.cancel());
        assertFalse(call.handshake(SandboxProtocol.VERSION, PEER_UID, PEER_PID, 0));
        assertFalse(call.descriptor());
        assertFalse(call.sending());
        assertFalse(call.claimResponse());
        assertEquals(-1, call.pid());
    }

    @Test public void aCancelledCallIsObservableAsAFailureWithAReason() {
        SandboxCall call = armed();
        assertTrue(call.cancel());
        assertEquals(1, ends.size());
        assertTrue(call.ended());
        assertFalse(call.succeeded());
        assertFalse(call.reason().isEmpty());
    }
}
