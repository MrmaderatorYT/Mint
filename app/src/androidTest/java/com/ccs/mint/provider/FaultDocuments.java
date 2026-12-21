package com.ccs.mint.provider;

import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;

/** Client side of the fault provider for instrumentation code running in Mint. */
public final class FaultDocuments {
    public static final String DENY = FaultStore.DENY;
    public static final String DENY_WRITE = FaultStore.DENY_WRITE;
    public static final String FULL = FaultStore.FULL;
    public static final String FAIL_WRITE = FaultStore.FAIL_WRITE;
    public static final String FAIL_READ = FaultStore.FAIL_READ;
    public static final String DIE_WRITE = FaultStore.DIE_WRITE;
    public static final String DROP_WRITE = FaultStore.DROP_WRITE;
    public static final String DIE_READ = FaultStore.DIE_READ;
    public static final String EOF_READ = FaultStore.EOF_READ;
    private static final Uri CONTROL = Uri.parse("content://" + FaultDocumentsControl.AUTHORITY);

    private static Bundle call(Context context, String method, String arg, Bundle extras) {
        Bundle result = context.getContentResolver().call(CONTROL, method, arg, extras);
        if (result == null) throw new IllegalStateException("Fault control returned nothing for " + method);
        return result;
    }

    private static String id(Uri document) { return DocumentsContract.getDocumentId(document); }

    /** A new document holding {@code contents}, granted to Mint for reading and writing. */
    public static Uri create(Context context, String name, byte[] contents) {
        Bundle extras = new Bundle();
        if (contents != null) extras.putByteArray("bytes", contents);
        return FaultDocumentsControl.documentUri(call(context, "create", name, extras).getString("id"));
    }

    /** What the provider stored, read in the provider's process; null when the document is gone. */
    public static byte[] stored(Context context, Uri document) {
        Bundle result = call(context, "read", id(document), null);
        return result.getBoolean("exists") ? result.getByteArray("bytes") : null;
    }

    public static void arm(Context context, Uri document, String kind, long after) {
        Bundle extras = new Bundle();
        extras.putString("kind", kind);
        extras.putLong("after", after);
        call(context, "arm", id(document), extras);
    }

    public static void disarm(Context context, Uri document) { call(context, "disarm", id(document), null); }
    public static void grant(Context context, Uri document) { call(context, "grant", id(document), null); }
    public static void revoke(Context context, Uri document) { call(context, "revoke", id(document), null); }
    public static void delete(Context context, Uri document) { call(context, "delete", id(document), null); }
    public static int providerPid(Context context) { return call(context, "pid", null, null).getInt("pid"); }

    private FaultDocuments() {}
}
