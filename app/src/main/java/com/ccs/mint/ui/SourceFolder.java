package com.ccs.mint.ui;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** Reads files of a document tree that the user chose. Names are matched, never paths. */
final class SourceFolder {
    private static final int MAX_BYTES = 16 * 1024 * 1024;

    private SourceFolder() {}

    @Nullable
    static Uri find(@NonNull ContentResolver resolver, @NonNull Uri tree, @NonNull List<String> parts) {
        String id = DocumentsContract.getTreeDocumentId(tree);
        for (int index = 0; index < parts.size(); index++) {
            id = child(resolver, tree, id, parts.get(index), index + 1 < parts.size());
            if (id == null) return null;
        }
        return parts.isEmpty() ? null : DocumentsContract.buildDocumentUriUsingTree(tree, id);
    }

    /** How many trailing components of the recorded path the folder contains; 0 for none. */
    static int matchingSuffix(@NonNull ContentResolver resolver, @NonNull Uri tree, @NonNull List<String> parts) {
        // The longest match says the most about which folder this is.
        for (int count = Math.min(parts.size(), 32); count > 0; count--)
            if (find(resolver, tree, parts.subList(parts.size() - count, parts.size())) != null) return count;
        return 0;
    }

    @Nullable
    private static String child(ContentResolver resolver, Uri tree, String parent, String name, boolean folder) {
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent);
        String[] columns = {DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE};
        try (Cursor cursor = resolver.query(children, columns, null, null, null)) {
            while (cursor != null && cursor.moveToNext())
                if (name.equals(cursor.getString(1))
                        && folder == DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(2)))
                    return cursor.getString(0);
        }
        return null;
    }

    @NonNull
    static String read(@NonNull ContentResolver resolver, @NonNull Uri document) throws IOException {
        try (InputStream input = resolver.openInputStream(document)) {
            if (input == null) throw new IOException("the document has no content");
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[64 * 1024];
            for (int count; (count = input.read(buffer)) >= 0; ) {
                if (bytes.size() + count > MAX_BYTES) throw new IOException("the source file is larger than 16 MB");
                bytes.write(buffer, 0, count);
            }
            return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
