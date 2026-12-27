package com.ccs.mint.provider;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.provider.DocumentsContract;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

/** Fixture control for the fault provider, in the provider's process and UID.
 * Only the Mint package under test may call it. Granting from here is what
 * the system picker does for a document the user selects. */
public final class FaultDocumentsControl extends ContentProvider {
    private static final int GRANT = Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION;

    @Override public boolean onCreate() { return true; }

    /** The package under test, from a context of either package. A measuring build has a name of its own. */
    private static String target(Context context) {
        String name = context.getPackageName();
        return name.endsWith(".test") ? name.substring(0, name.length() - ".test".length()) : name;
    }

    private static String documents(Context context) { return target(context) + ".test.faultdocuments"; }

    /** Where the fault control answers. */
    public static Uri control(Context context) { return Uri.parse("content://" + target(context) + ".test.faultcontrol"); }

    static Uri documentUri(Context context, String id) { return DocumentsContract.buildDocumentUri(documents(context), id); }

    @Override public Bundle call(String method, String arg, Bundle extras) {
        final String target = target(getContext());
        if (!target.equals(getCallingPackage())) throw new SecurityException("Fault control is for " + target + " only");
        Bundle result = new Bundle();
        try {
            switch (method) {
                case "create": {
                    String id = FaultStore.create(getContext(), arg, extras == null ? null : extras.getByteArray("bytes"));
                    getContext().grantUriPermission(target, documentUri(getContext(), id), GRANT);
                    result.putString("id", id);
                    break;
                }
                case "read": {
                    File file = FaultStore.document(getContext(), arg);
                    result.putBoolean("exists", file.isFile());
                    if (file.isFile()) result.putByteArray("bytes", Files.readAllBytes(file.toPath()));
                    break;
                }
                case "arm":
                    FaultStore.arm(getContext(), arg, extras.getString("kind"), extras.getLong("after"));
                    break;
                case "disarm":
                    FaultStore.disarm(getContext(), arg);
                    break;
                case "grant":
                    getContext().grantUriPermission(target, documentUri(getContext(), arg), GRANT);
                    break;
                case "grantTree": {
                    // What the system picker does when the user chooses a folder.
                    Uri tree = DocumentsContract.buildTreeDocumentUri(documents(getContext()), FaultDocumentsProvider.ROOT);
                    getContext().grantUriPermission(target, tree, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | android.content.Intent.FLAG_GRANT_PREFIX_URI_PERMISSION | android.content.Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                    result.putString("tree", tree.toString());
                    break;
                }
                case "revoke":
                    getContext().revokeUriPermission(target, documentUri(getContext(), arg), GRANT);
                    break;
                case "delete":
                    getContext().revokeUriPermission(target, documentUri(getContext(), arg), GRANT);
                    FaultStore.delete(getContext(), arg);
                    break;
                case "pid":
                    break;
                default:
                    throw new IllegalArgumentException("Unknown fault control method " + method);
            }
        } catch (IOException failure) {
            throw new IllegalStateException(failure.getMessage(), failure);
        }
        result.putInt("pid", Process.myPid());
        return result;
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] arguments, String sort) {
        return null;
    }

    @Override public String getType(Uri uri) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { return null; }
    @Override public int delete(Uri uri, String selection, String[] arguments) { return 0; }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] arguments) { return 0; }
}
