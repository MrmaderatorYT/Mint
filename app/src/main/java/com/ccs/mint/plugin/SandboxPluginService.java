package com.ccs.mint.plugin;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;
import com.ccs.mint.core.MintSession;
import java.util.concurrent.atomic.AtomicBoolean;

/** Each bindIsolatedService instance owns exactly one native invocation. */
public final class SandboxPluginService extends Service {
    private final AtomicBoolean used = new AtomicBoolean();

    private static boolean isolated() {
        return Build.VERSION.SDK_INT >= 29 && Process.isIsolated();
    }

    @Override public IBinder onBind(Intent intent) {
        // Fail before loading the native runtime if the manifest/platform is wrong.
        return isolated() ? endpoint : null;
    }

    private final Binder endpoint = new Binder() {
        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if (!isolated() || data.dataSize() > SandboxProtocol.MAX_REQUEST_BYTES) return false;
            data.enforceInterface(SandboxProtocol.SERVICE);
            if (code == SandboxProtocol.HELLO && !used.get() && reply != null) {
                reply.writeInt(SandboxProtocol.VERSION);
                reply.writeInt(Process.myUid());
                reply.writeInt(Process.myPid());
                return true;
            }
            // One request per bound instance: a reused worker cannot be handed a second, older file.
            if (code != SandboxProtocol.RUN || !used.compareAndSet(false, true)) return false;
            IBinder callback = null;
            try {
                callback = data.readStrongBinder();
                final SandboxProtocol.Request request = SandboxProtocol.readRun(data, callback);
                // The worker thread owns the request, including both descriptors, from here.
                new Thread(() -> execute(request), "Mint isolated plugin").start();
            } catch (RuntimeException error) {
                deliver(callback, false, "Rejected isolated request: " + error.getMessage());
            }
            return true;
        }
    };

    private void execute(SandboxProtocol.Request request) {
        try {
            SandboxProtocol.checkDescriptor(request.binary, SandboxProtocol.MAX_BINARY_BYTES);
            SandboxProtocol.checkDescriptor(request.plugin, SandboxProtocol.MAX_PLUGIN_BYTES);
            if (!isolated()) throw new SecurityException("Worker is not isolated");
            final String path = "/proc/self/fd/" + request.binary.getFd();
            try (MintSession session = request.architecture.isEmpty() ? MintSession.openDescriptor(request.binary.getFd()) :
                    request.slice ? MintSession.openMachO(path, request.architecture) : MintSession.openRaw(path, request.architecture, request.base, request.entry)) {
                session.analyze();
                session.loadPluginDescriptor(request.plugin.getFd());
                deliver(request.callback, true, session.runPlugin(request.command, request.arguments, false));
            }
        } catch (Exception | LinkageError error) {
            deliver(request.callback, false, "Isolated plugin failed: " + error.getMessage());
        } finally {
            request.close();
        }
    }

    private static void deliver(IBinder callback, boolean success, String text) {
        if (callback == null) return;
        if (text == null) text = "No plugin output";
        if (text.length() > SandboxProtocol.MAX_RESULT_CHARS) text = text.substring(0, SandboxProtocol.MAX_RESULT_CHARS - 48) + "\n[isolated output truncated]";
        Parcel result = Parcel.obtain();
        try {
            result.writeInterfaceToken(SandboxProtocol.RESULT);
            result.writeInt(success ? 1 : 0); result.writeString(text);
            callback.transact(SandboxProtocol.DELIVER, result, null, IBinder.FLAG_ONEWAY);
        } catch (RemoteException | RuntimeException ignored) { }
        finally { result.recycle(); }
    }

    @Override public void onDestroy() {
        super.onDestroy();
        // Bound-only, single-use worker: no plugin threads survive a normal unbind, so a cancelled
        // or timed-out call cannot leave the worker computing behind the client.
        if (isolated()) Process.killProcess(Process.myPid());
    }
}
