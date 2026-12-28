package com.ccs.mint.ui;

import androidx.annotation.NonNull;

import com.ccs.mint.core.ProgramOutline;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** The contents of the Symbol Tree and the Program Trees. */
final class SymbolTree {
    static final String IMPORTS = "Imports", EXPORTS = "Exports", FUNCTIONS = "Functions", LABELS = "Labels", NAMESPACES = "Namespaces";
    /** Where Ghidra puts an import whose library the file does not name. */
    static final String EXTERNAL = "<EXTERNAL>";

    /** What the tree says in the language of the user. */
    interface Texts {
        /** The title of a folder with one of the names above. */
        @NonNull String folder(@NonNull String name);
        /** For a folder that shows only a part of its symbols. */
        @NonNull String omitted(long count);
    }

    private SymbolTree() {}

    @NonNull
    static List<TreeNode> build(@NonNull List<ProgramFunction> functions, @NonNull ProgramOutline outline, @NonNull Texts texts) {
        TreeNode imports = TreeNode.folder(TreeNode.Kind.FOLDER, IMPORTS, texts.folder(IMPORTS), "");
        Map<String, List<TreeNode>> libraries = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (ProgramOutline.Symbol symbol : outline.imports) {
            String library = symbol.origin().isEmpty() ? EXTERNAL : symbol.origin();
            libraries.computeIfAbsent(library, name -> new ArrayList<>()).add(TreeNode.leaf(TreeNode.Kind.IMPORT,
                    IMPORTS + '/' + library + '/' + symbol.name(), symbol.name(), place(symbol.address()), symbol.address()));
        }
        for (Map.Entry<String, List<TreeNode>> library : libraries.entrySet()) {
            String title = library.getKey().equals(EXTERNAL) ? texts.folder(EXTERNAL) : library.getKey();
            TreeNode node = TreeNode.folder(TreeNode.Kind.LIBRARY, IMPORTS + '/' + library.getKey(), title, count(library.getValue().size()));
            sorted(library.getValue()).forEach(node::add);
            imports.add(node);
        }

        Set<Long> entries = new HashSet<>();
        List<TreeNode> named = new ArrayList<>(functions.size());
        for (ProgramFunction function : functions) {
            entries.add(function.entry());
            named.add(function(FUNCTIONS, function.entry(), function.label()));
        }

        List<TreeNode> exported = new ArrayList<>();
        for (ProgramOutline.Symbol symbol : outline.exports)
            exported.add(entries.contains(symbol.address()) ? function(EXPORTS, symbol.address(), symbol.name()) : label(EXPORTS, symbol));
        for (ProgramOutline.Symbol symbol : outline.forwards)
            exported.add(TreeNode.leaf(TreeNode.Kind.IMPORT, EXPORTS + '/' + symbol.name(), symbol.name(), "→ " + symbol.origin(), TreeNode.NO_ADDRESS));

        List<TreeNode> labels = new ArrayList<>();
        Set<Long> labelled = new HashSet<>();
        for (ProgramOutline.Symbol symbol : outline.labels) {
            labels.add(label(LABELS, symbol));
            labelled.add(symbol.address());
        }
        for (Map.Entry<Long, String> name : outline.names.entrySet())
            if (!entries.contains(name.getKey()) && !labelled.contains(name.getKey()))
                labels.add(label(LABELS, new ProgramOutline.Symbol(name.getKey(), name.getValue(), "")));

        List<TreeNode> roots = new ArrayList<>();
        roots.add(note(imports, outline, texts, "import"));
        roots.add(note(fill(EXPORTS, exported, texts), outline, texts, "export"));
        roots.add(fill(FUNCTIONS, named, texts));
        roots.add(note(fill(LABELS, labels, texts), outline, texts, "label"));
        TreeNode namespaces = namespaces(functions, texts);
        if (!namespaces.children.isEmpty()) roots.add(namespaces);
        return roots;
    }

    /** One folder per C++ scope or Java package. A native file does not say which scopes are classes. */
    private static TreeNode namespaces(List<ProgramFunction> functions, Texts texts) {
        TreeNode root = TreeNode.folder(TreeNode.Kind.FOLDER, NAMESPACES, texts.folder(NAMESPACES), "");
        Map<String, TreeNode> known = new TreeMap<>();
        for (ProgramFunction function : functions) {
            List<String> path = scope(function.label());
            if (path.size() < 2) continue;
            TreeNode parent = root;
            StringBuilder id = new StringBuilder(NAMESPACES);
            for (String part : path.subList(0, path.size() - 1)) {
                id.append('/').append(part);
                TreeNode next = known.get(id.toString());
                if (next == null) {
                    next = TreeNode.folder(TreeNode.Kind.NAMESPACE, id.toString(), part, "");
                    known.put(id.toString(), next);
                    parent.add(next);
                }
                parent = next;
            }
            parent.add(function(id.toString(), function.entry(), path.get(path.size() - 1)));
        }
        known.values().forEach(node -> node.children.sort(ORDER));
        root.children.sort(ORDER);
        return root;
    }

    /**
     * The parts of a C++ or Java name. {@code a::B<c::d>::f(e::g) const} has the parts a, B&lt;c::d&gt; and f(e::g) const.
     * A name with a return type or anything else in front of its scope is left whole.
     */
    @NonNull
    static List<String> scope(@NonNull String name) {
        List<String> parts = new ArrayList<>();
        int method = name.indexOf(";->");
        if (method > 0 && name.charAt(0) == 'L') {  // A method of an Android class: Lcom/app/Main;->onCreate
            Collections.addAll(parts, name.substring(1, method).split("/"));
            parts.add(name.substring(method + 3));
            return parts;
        }
        int depth = 0, from = 0;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (depth == 0 && i == from && name.startsWith("operator", i)
                    && (i + 8 == name.length() || !Character.isJavaIdentifierPart(name.charAt(i + 8)))) break;
            // `(anonymous namespace)` is a scope, any other bracket at this level starts the arguments.
            if (c == '(' && depth == 0 && !name.startsWith("(anonymous", i)) break;
            if (c == ' ' && depth == 0) return List.of(name);
            if (c == '<' || c == '(') depth++;
            else if ((c == '>' || c == ')') && depth > 0) depth--;
            else if (c == ':' && depth == 0 && i > from && i + 1 < name.length() && name.charAt(i + 1) == ':') {
                parts.add(name.substring(from, i));
                from = ++i + 1;
            }
        }
        if (parts.isEmpty() || from >= name.length()) return List.of(name);
        parts.add(name.substring(from));
        return parts;
    }

    /** The parts of the file in memory, under the name of the program. */
    @NonNull
    static List<TreeNode> sections(@NonNull String program, @NonNull ProgramOutline outline) {
        TreeNode root = TreeNode.folder(TreeNode.Kind.PROGRAM, "program", program, "");
        for (ProgramOutline.Section section : outline.sections)
            root.add(TreeNode.leaf(TreeNode.Kind.SECTION, section.name() + '@' + section.start(), section.name(),
                    TreeNode.hex(section.start()) + "  " + section.permissions(), section.start()));
        return List.of(root);
    }

    private static final Comparator<TreeNode> ORDER = Comparator
            .comparing((TreeNode node) -> node.children == null)
            .thenComparing(node -> node.title, String.CASE_INSENSITIVE_ORDER)
            .thenComparing((a, b) -> Long.compareUnsigned(a.address, b.address));

    private static List<TreeNode> sorted(List<TreeNode> nodes) {
        Collections.sort(nodes, ORDER);
        return nodes;
    }

    private static TreeNode fill(String name, List<TreeNode> children, Texts texts) {
        TreeNode folder = TreeNode.folder(TreeNode.Kind.FOLDER, name, texts.folder(name), count(children.size()));
        sorted(children).forEach(folder::add);
        return folder;
    }

    private static TreeNode note(TreeNode folder, ProgramOutline outline, Texts texts, String kind) {
        Long missing = outline.omitted.get(kind);
        if (missing != null) folder.add(TreeNode.leaf(TreeNode.Kind.NOTE, folder.id + "/…", texts.omitted(missing), "", TreeNode.NO_ADDRESS));
        return folder;
    }

    private static TreeNode function(String folder, long entry, String name) {
        return TreeNode.leaf(TreeNode.Kind.FUNCTION, folder + '@' + entry, name, TreeNode.hex(entry), entry);
    }

    private static TreeNode label(String folder, ProgramOutline.Symbol symbol) {
        return TreeNode.leaf(TreeNode.Kind.LABEL, folder + '/' + symbol.name() + '@' + symbol.address(), symbol.name(), TreeNode.hex(symbol.address()), symbol.address());
    }

    private static String place(long address) { return address == ProgramOutline.NO_ADDRESS ? "" : TreeNode.hex(address); }

    private static String count(int size) { return size == 0 ? "" : String.valueOf(size); }
}
