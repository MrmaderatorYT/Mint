package com.ccs.mint.plugin;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import java.io.File;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main-thread owner of one unique isolated process. Never falls back to trusted loading.
 *
 * <p>The lifetime rules — one use, two descriptors, one response, one deadline, first reason wins —
 * live in {@link SandboxCall}; this class is only the Android plumbing. The handshake runs on its own
 * thread instead of the main thread, because a synchronous Binder exchange from the main thread would
 * otherwise block the very {@code Handler} that carries the deadline and the call could wait forever.
 */
public final class SandboxPluginClient implements AutoCloseable {
    public interface Callback { void completed(boolean success, String output, int workerUid, int workerPid); }
    private final Context context;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AtomicBoolean concluded = new AtomicBoolean();
    private final Callback callback;
    private final File binary, plugin;
    private final String command, arguments, architecture;
    private final long base, entry;
    private final boolean slice;
    private final SandboxCall call;
    /** One thread per call: a wedged handshake must not hold the next call or the UI. */
    private final ExecutorService handshake = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "Mint isolated handshake");
        thread.setDaemon(true);
        return thread;
    });
    private volatile boolean bound;

    /** plugin must be a disposable, read-only copy; this object deletes it on completion/cancellation. */
    public SandboxPluginClient(Context context, File binary, File plugin, String command, String arguments,
                               String architecture, long base, long entry, boolean slice, long timeoutMs, Callback callback) {
        if (Looper.myLooper() != Looper.getMainLooper()) throw new IllegalStateException("Use main thread");
        if (binary == null || plugin == null || callback == null || command == null || command.isEmpty() || command.length() > 160 ||
                arguments == null || arguments.length() > 4096 || architecture == null || architecture.length() > 64 ||
                command.indexOf('\0') >= 0 || arguments.indexOf('\0') >= 0 || architecture.indexOf('\0') >= 0)
            throw new IllegalArgumentException("Invalid isolated request");
        this.context = context.getApplicationContext(); this.binary = binary; this.plugin = plugin; this.command = command; this.arguments = arguments;
        this.architecture = architecture; this.base = base; this.entry = entry; this.slice = slice; this.callback = callback;        this.call = new SandboxCall(timeoutMs, Process.myUid(), Process.myPid(), new SandboxCall.Deadline() {
            @Override public void schedule(Runnable runnable, long delayMs) { main.postDelayed(runnable, delayMs); }
            @Override public void cancel(Runnable runnable) { main.removeCallbacks(runnable); }
        }, this::settle);
    }

    public void start() {
        if (Looper.myLooper() != Looper.getMainLooper()) throw new IllegalStateException("Use main thread");
        if (!call.start()) throw new IllegalStateException("Worker already used");
        if (Build.VERSION.SDK_INT < 29) { call.unsupported(); return; }
        // Armed before the bind call: the deadline has to cover the bind as well as the worker.
        call.arm();
        try {
            // Unique instance per run, never a shared process or reused plugin address space.
            bound = context.bindIsolatedService(new Intent(context, SandboxPluginService.class),
                    Context.BIND_AUTO_CREATE | Context.BIND_NOT_FOREGROUND,
                    "mint_" + UUID.randomUUID().toString().replace("-", ""), context.getMainExecutor(), connection);
            if (!bound) call.fail("Cannot bind isolated plugin worker");
        } catch (RuntimeException error) { call.fail("Cannot start isolated worker: " + error.getMessage()); }
    }

    private final Binder receiver = new Binder() {
        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            // Gate on the Binder thread before parsing or posting to the UI:
            // hostile repeated results cannot fill the application's main queue.
            if (code != SandboxProtocol.DELIVER || Binder.getCallingUid() != call.uid() || !call.claimResponse()) return false;
            boolean success = false; String output = "Rejected malformed isolated result";
            if (data.dataSize() <= SandboxProtocol.MAX_RESPONSE_BYTES) try {
                data.enforceInterface(SandboxProtocol.RESULT); success = data.readInt() == 1; output = data.readString();
                if (output == null || output.length() > SandboxProtocol.MAX_RESULT_CHARS || data.dataAvail() != 0) { success = false; output = "Rejected oversized isolated result"; }
            } catch (RuntimeException error) { success = false; output = "Rejected invalid isolated result"; }
            call.complete(success, output);
            return true;
        }
    };

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder remote) {
            if (call.ended()) return;
            try { handshake.execute(() -> connect(remote)); }
            catch (RejectedExecutionException error) { call.fail("Isolated worker unavailable: call already finished"); }
        }
        @Override public void onServiceDisconnected(ComponentName name) { call.serviceDied(); }
        @Override public void onBindingDied(ComponentName name) { call.bindingDied(); }
        @Override public void onNullBinding(ComponentName name) { call.noBinding(); }
    };

    /** Runs off the main thread; a wedged worker blocks only this thread, never the deadline. */
    private void connect(IBinder remote) {
        Parcel request = Parcel.obtain(), response = Parcel.obtain();
        try {
            // This handshake runs before any native plugin/runtime is loaded.
            request.writeInterfaceToken(SandboxProtocol.SERVICE);
            if (!remote.transact(SandboxProtocol.HELLO, request, response, 0))
                throw new SecurityException("Invalid worker handshake");
            int version = response.readInt(), uid = response.readInt(), pid = response.readInt();
            if (!call.handshake(version, uid, pid, response.dataAvail())) return;
            request.recycle(); request = Parcel.obtain();
            request.writeInterfaceToken(SandboxProtocol.SERVICE); request.writeStrongBinder(receiver); request.writeInt(SandboxProtocol.VERSION);
            request.writeInt(SandboxCall.DESCRIPTORS);
            try (ParcelFileDescriptor input = ParcelFileDescriptor.open(binary, ParcelFileDescriptor.MODE_READ_ONLY);
                 ParcelFileDescriptor code = ParcelFileDescriptor.open(plugin, ParcelFileDescriptor.MODE_READ_ONLY)) {
                // Exactly one descriptor per side, and the count is a checked precondition of the send.
                call.descriptor(); call.descriptor();
                input.writeToParcel(request, 0); code.writeToParcel(request, 0);
                request.writeString(command); request.writeString(arguments); request.writeString(architecture);
                request.writeLong(base); request.writeLong(entry); request.writeInt(slice ? 1 : 0);
                if (!call.sending() || request.dataSize() > SandboxProtocol.MAX_REQUEST_BYTES ||
                        !remote.transact(SandboxProtocol.RUN, request, null, IBinder.FLAG_ONEWAY))
                    throw new SecurityException("Isolated worker rejected request");
            }
        } catch (Exception error) { call.fail("Isolated worker unavailable: " + error.getMessage()); }
        finally { request.recycle(); response.recycle(); }
    }

    /** Worker UID once the handshake was accepted, otherwise -1. */
    public int workerUid() { return call.uid(); }

    /** Worker PID once the handshake was accepted, otherwise -1. Useful to observe a cancellation. */
    public int workerPid() { return call.pid(); }

    /**
     * Every terminal transition ends here, including the deadline, so a path that forgets to call it
     * cannot leave the worker bound. Runs on the machine's thread and moves teardown to the main one.
     */
    private void settle() {
        if (!call.ended()) return;
        if (Looper.myLooper() == Looper.getMainLooper()) conclude();
        else main.post(this::conclude);
    }

    private void conclude() {
        if (!concluded.compareAndSet(false, true)) return;
        if (bound) { bound = false; try { context.unbindService(connection); } catch (RuntimeException ignored) { } }
        // Unbinding destroys the single-use worker, whose onDestroy kills the isolated process, so a
        // cancelled, timed-out or dead call cannot leave the worker computing behind the client.
        handshake.shutdown();
        plugin.delete();
        callback.completed(call.succeeded(), call.reason(), call.uid(), call.pid());
    }

    @Override public void close() {
        if (Looper.myLooper() != Looper.getMainLooper()) { main.post(this::close); return; }
        call.cancel();
    }
}
