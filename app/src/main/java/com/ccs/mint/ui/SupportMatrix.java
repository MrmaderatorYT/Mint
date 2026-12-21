package com.ccs.mint.ui;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The committed support matrix, read as the app ships it.
 *
 * <p>The engine already reports a completeness verdict per analysis, but it does
 * not carry the cell limits: those live in {@code support-matrix.json} and only
 * there. Re-typing them in Java would let the UI drift from the file that the
 * verifier and the native mirror are held to, so the asset is parsed here and the
 * status and limit sentences are quoted verbatim. Nothing is summarised: a
 * production cell with an experimental operation must still read experimental.
 *
 * <p>Lookup is by detected format, ISA and target byte order. A plugin decoder or
 * a tuple the matrix does not list resolves to no row, and that has its own
 * explicit wording rather than a guessed neighbour.
 */
final class SupportMatrix {

    /** Asset name the build copies from {@code docs/production/support-matrix.json}. */
    static final String ASSET = "support-matrix.json";

    /** Display order: the operations a user meets while browsing come first. */
    static final String[] OPERATIONS = {
            "load", "listing", "cfg", "lift", "decompile", "typed_abi_storage",
            "assembler", "patch_export", "interpreter", "debug_import", "external_debug"};

    private static volatile SupportMatrix cached;

    private final Map<String, String> contract;
    private final String defaultClause;
    private final String displayClause;
    private final String unsupportedLimits;
    private final List<Row> rows;

    /**
     * One matrix cell: a profile row plus the resolved status and limit text of
     * each of its operations.
     */
    static final class Row {
        final String id;
        final String format;
        final String isa;
        final String order;
        final String scope;
        final List<String> abis;
        final List<Op> operations;

        private Row(String id, String format, String isa, String order, String scope, List<String> abis,
                    List<Op> operations) {
            this.id = id;
            this.format = format;
            this.isa = isa;
            this.order = order;
            this.scope = scope;
            this.abis = abis;
            this.operations = operations;
        }

        /** A contiguous, greppable identity of the cell: format, ISA, order and every named ABI. */
        String cellText() {
            StringBuilder out = new StringBuilder(format).append(" · ").append(isa).append(" · ").append(order);
            for (String abi : abis) out.append(" · ").append(abi);
            return out.toString();
        }

        Op operation(String name) {
            for (Op op : operations) if (op.operation.equals(name)) return op;
            return null;
        }

        boolean isProduction() {
            return "production_1_0".equals(scope);
        }
    }

    /** One operation of a row. {@code status} is the matrix token, never a label. */
    static final class Op {
        final String operation;
        final String status;
        final String limits;

        private Op(String operation, String status, String limits) {
            this.operation = operation;
            this.status = status;
            this.limits = limits;
        }
    }

    private SupportMatrix(Map<String, String> contract, String defaultClause, String displayClause,
                          String unsupportedLimits, List<Row> rows) {
        this.contract = contract;
        this.defaultClause = defaultClause;
        this.displayClause = displayClause;
        this.unsupportedLimits = unsupportedLimits;
        this.rows = rows;
    }

    /** Reads the matrix from one stream. The stream is not closed. */
    static SupportMatrix parse(InputStream source) throws IOException, JSONException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        for (int read; (read = source.read(chunk)) != -1; ) buffer.write(chunk, 0, read);
        JSONObject matrix = new JSONObject(new String(buffer.toByteArray(), StandardCharsets.UTF_8));

        Map<String, String> contract = new LinkedHashMap<>();
        JSONObject contractJson = matrix.getJSONObject("status_contract");
        for (String status : new String[]{"production", "experimental", "unsupported"}) {
            contract.put(status, contractJson.getString(status));
        }
        JSONObject rowContract = matrix.getJSONObject("row_contract");
        JSONObject capabilities = matrix.getJSONObject("capabilities");
        String unsupportedLimits = capabilities.getJSONObject(
                matrix.getString("default_operation_capability")).getString("limits");

        List<Row> rows = new ArrayList<>();
        JSONArray profiles = matrix.getJSONArray("profiles");
        for (int index = 0; index < profiles.length(); ++index) {
            JSONObject profile = profiles.getJSONObject(index);
            JSONObject operationsJson = profile.getJSONObject("operations");
            List<Op> operations = new ArrayList<>();
            for (String operation : OPERATIONS) {
                String capability = operationsJson.optString(operation, "");
                if (capability.isEmpty()) continue;
                // A missing capability object cannot be resolved; the default
                // tuple text is the honest answer rather than a skipped operation.
                JSONObject capabilityJson = capabilities.optJSONObject(capability);
                operations.add(capabilityJson == null
                        ? new Op(operation, "unsupported", unsupportedLimits)
                        : new Op(operation, capabilityJson.getString("status"),
                                capabilityJson.getString("limits")));
            }
            List<String> abis = new ArrayList<>();
            JSONArray abiJson = profile.getJSONArray("target_abis");
            for (int abi = 0; abi < abiJson.length(); ++abi) abis.add(abiJson.getString(abi));
            rows.add(new Row(profile.getString("id"), profile.getString("format"),
                    profile.getString("target_isa"), profile.getString("byte_order"),
                    profile.getString("scope"), Collections.unmodifiableList(abis),
                    Collections.unmodifiableList(operations)));
        }
        return new SupportMatrix(Collections.unmodifiableMap(contract), rowContract.getString("default"),
                rowContract.getString("display"), unsupportedLimits, Collections.unmodifiableList(rows));
    }

    /** Loads the shipped asset once per process. A read failure is not cached. */
    static SupportMatrix load(Context context) throws IOException, JSONException {
        SupportMatrix ready = cached;
        if (ready != null) return ready;
        synchronized (SupportMatrix.class) {
            if (cached != null) return cached;
            try (InputStream source = context.getAssets().open(ASSET)) {
                cached = parse(source);
            }
            return cached;
        }
    }

    /**
     * The cell for a detected triple. ISA aliases follow the engine's spelling of
     * the same architecture; order falls back to little only when the caller has
     * no byte-order fact, which is a guess the caller can see in the text.
     */
    Row resolve(String format, String isa, String order) {
        String arch = normaliseIsa(isa);
        String bytes = order == null ? "little" : order;
        for (Row row : rows) {
            if (row.format.equalsIgnoreCase(format)
                    && row.isa.equals(arch)
                    && row.order.equalsIgnoreCase(bytes)) return row;
        }
        return null;
    }

    /** The engine prints AArch64 as {@code arm64}; the matrix spells it {@code aarch64}. */
    static String normaliseIsa(String isa) {
        if (isa == null) return "";
        String value = isa.trim().toLowerCase(Locale.ROOT);
        if (value.equals("arm64") || value.equals("aarch64")) return "aarch64";
        if (value.equals("x86_64") || value.equals("amd64")) return "x86-64";
        if (value.equals("i386") || value.equals("x86")) return "x86-32";
        if (value.equals("arm32")) return "arm";
        if (value.equals("rv32")) return "riscv32";
        if (value.equals("rv64")) return "riscv64";
        return value;
    }

    String contractText(String status) {
        String text = contract.get(status);
        return text == null ? "" : text;
    }

    /** Exact matrix wording for a tuple that has no row. */
    String unlistedLimits() {
        return unsupportedLimits;
    }

    String unlistedClause() {
        return defaultClause;
    }

    String displayClause() {
        return displayClause;
    }

    /** One-line identity of a resolved or unlisted cell. */
    static String statusLine(Row row, String format, String isa, String abiFallback) {
        if (row != null) return row.cellText() + " · cell " + row.id + " (" + row.scope + ")";
        String arch = normaliseIsa(isa);
        StringBuilder out = new StringBuilder(format == null ? "unknown" : format)
                .append(" · ").append(arch.isEmpty() ? "unknown" : arch);
        if (abiFallback != null && !abiFallback.isEmpty()) out.append(" · ").append(abiFallback);
        return out.append(" · no matrix row").toString();
    }

    /**
     * The full cell: which statuses it holds, the exact contract sentence for each
     * status present, and each operation with its verbatim limit text.
     */
    String details(Row row) {
        StringBuilder out = new StringBuilder();
        if (row == null) {
            out.append(defaultClause).append("\n\n").append(unsupportedLimits);
            return out.toString();
        }
        out.append(row.cellText()).append(" · cell ").append(row.id)
                .append(" (").append(row.scope).append(")\n");
        List<String> seen = new ArrayList<>();
        for (Op op : row.operations) if (!seen.contains(op.status)) seen.add(op.status);
        for (String status : seen) out.append(status).append(": ").append(contractText(status)).append('\n');
        out.append('\n');
        for (Op op : row.operations) {
            out.append(op.operation).append(" [").append(op.status).append("]: ")
                    .append(op.limits).append('\n');
        }
        return out.toString();
    }
}
