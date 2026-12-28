package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;

import com.ccs.mint.core.ProgramOutline;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class SymbolTreeTest {
    private static final ProgramOutline OUTLINE = ProgramOutline.parse(String.join("\n",
            "section\t1000\t512\tr-x\t.text", "section\t2000\t64\trw-\t.data",
            "import\t4910\tlibc.so\tmemcmp", "import\t4900\tlibc.so\tfree", "import\t\t\tlost",
            "export\t1000\tmain", "export\t2000\ttable", "forward\tsleep\tKERNEL32.Sleep",
            "label\t2000\ttable", "name\t1000\tmain", "name\t2010\tcounter", "omitted\tlabel\t7"));
    private static final List<ProgramFunction> FUNCTIONS = List.of(new ProgramFunction(0x1040, 16, 4, "ui::Window::draw(int)"),
            new ProgramFunction(0x1000, 32, 8, "main"), new ProgramFunction(0x1060, 16, 4, "ui::Window::~Window()"), new ProgramFunction(0x1080, 4, 1, null));

    private static final SymbolTree.Texts TEXTS = new SymbolTree.Texts() {
        @NonNull @Override public String folder(@NonNull String name) { return name; }
        @NonNull @Override public String omitted(long count) { return count + " more"; }
    };

    private static List<TreeNode> tree() { return SymbolTree.build(FUNCTIONS, OUTLINE, TEXTS); }

    private static List<String> shown(Set<String> open, String filter) {
        List<String> out = new ArrayList<>();
        for (TreeNode.Row row : TreeNode.rows(tree(), open, filter)) out.add("  ".repeat(row.depth()) + row.node().title);
        return out;
    }

    @Test
    public void startsWithTheFoldersOfGhidra() {
        assertEquals(List.of("Imports", "Exports", "Functions", "Labels", "Namespaces"), shown(Set.of(), ""));
    }

    /** The folders that the user has opened are kept by their ids, so these must not change with the language. */
    @Test
    public void aTranslationChangesTheTitlesOnly() {
        List<TreeNode> translated = SymbolTree.build(FUNCTIONS, OUTLINE, new SymbolTree.Texts() {
            @NonNull @Override public String folder(@NonNull String name) { return "[" + name + "]"; }
            @NonNull @Override public String omitted(long count) { return "+" + count; }
        });
        assertEquals(List.of("[Imports]", "[Exports]", "[Functions]", "[Labels]", "[Namespaces]"), translated.stream().map(node -> node.title).toList());
        assertEquals(tree().stream().map(node -> node.id).toList(), translated.stream().map(node -> node.id).toList());
        assertEquals(List.of("[<EXTERNAL>]", "libc.so"), translated.get(0).children.stream().map(node -> node.title).toList());
        assertEquals("Imports/<EXTERNAL>", translated.get(0).children.get(0).id);
    }

    @Test
    public void groupsImportsByLibrary() {
        assertEquals(List.of("Imports", "  <EXTERNAL>", "  libc.so", "    free", "    memcmp", "Exports", "Functions", "Labels", "Namespaces"),
                shown(Set.of("Imports", "Imports/libc.so"), ""));
    }

    @Test
    public void sortsFunctionsByNameAndNamesTheRest() {
        assertEquals(List.of("  main", "  sub_1080", "  ui::Window::draw(int)", "  ui::Window::~Window()"), shown(Set.of("Functions"), "").subList(3, 7));
    }

    @Test
    public void keepsDataAndUserNamesInLabels() {
        assertEquals(List.of("  counter", "  table", "  7 more"), shown(Set.of("Labels"), "").subList(4, 7));
    }

    @Test
    public void anExportLeadsToItsFunctionOrData() {
        TreeNode exports = tree().get(1);
        assertEquals(List.of(TreeNode.Kind.FUNCTION, TreeNode.Kind.IMPORT, TreeNode.Kind.LABEL), exports.children.stream().map(node -> node.kind).toList());
        assertEquals("→ KERNEL32.Sleep", exports.children.get(1).detail);
        assertEquals(TreeNode.NO_ADDRESS, exports.children.get(1).address);
    }

    @Test
    public void opensTheFoldersOfAMatch() {
        assertEquals(List.of("Functions", "  ui::Window::draw(int)", "Namespaces", "  ui", "    Window", "      draw(int)"), shown(Set.of(), "Draw"));
        assertEquals(List.of("Functions", "  main"), shown(Set.of(), " 00001000 ").subList(2, 4));
        assertEquals(List.of(), shown(Set.of("Functions"), "nothing like this"));
    }

    @Test
    public void splitsScopesOutsideBrackets() {
        assertEquals(List.of("a", "B<c::d>", "f(e::g) const"), SymbolTree.scope("a::B<c::d>::f(e::g) const"));
        assertEquals(List.of("(anonymous namespace)", "f()"), SymbolTree.scope("(anonymous namespace)::f()"));
        assertEquals(List.of("A", "operator()(int, b::c)"), SymbolTree.scope("A::operator()(int, b::c)"));
        assertEquals(List.of("A", "operator<(A const&)"), SymbolTree.scope("A::operator<(A const&)"));
        assertEquals(List.of("A", "operator bool()"), SymbolTree.scope("A::operator bool()"));
        assertEquals(List.of("operators", "f()"), SymbolTree.scope("operators::f()"));
        assertEquals(List.of("com", "a", "B", "run"), SymbolTree.scope("Lcom/a/B;->run"));
        for (String whole : List.of("main", "f(a::b)", "vtable for a::b", "int a::f<int>(int)", "a::", "::f"))
            assertEquals(List.of(whole), SymbolTree.scope(whole));
    }

    @Test
    public void listsSectionsUnderTheProgram() {
        List<TreeNode> roots = SymbolTree.sections("app", OUTLINE);
        assertEquals("app", roots.get(0).title);
        assertEquals("00002000  rw-", roots.get(0).children.get(1).detail);
        assertTrue(roots.get(0).children.stream().allMatch(node -> node.kind == TreeNode.Kind.SECTION));
    }

    @Test
    public void findsFunctionsAroundAnAddress() {
        ProgramIndex index = new ProgramIndex(FUNCTIONS, OUTLINE, Map.of(), false);
        assertEquals("main", index.functionAt(0x101f).label());
        assertEquals(null, index.functionAt(0x1020));
        assertEquals(0x1040, index.next(0x1000).entry());
        assertEquals(0x1000, index.previous(0x1010).entry());
        assertEquals(null, index.previous(0x1000));
        assertEquals(null, index.next(0x1080));
        assertEquals(0x1000, index.start());
        assertEquals(Map.of("main", 0x1000L), index.linkable());
        assertEquals(0, ProgramIndex.EMPTY.start());
        List<ProgramFunction> methods = List.of(new ProgramFunction(0x10, 0, 0, "outside"), new ProgramFunction(0x20, 6, 3, "own"));
        assertEquals("a method without code", 0x20, new ProgramIndex(methods, new ProgramOutline(), Map.of(), false).start());
    }

    @Test
    public void findsTheLongFunctionAroundAShortOne() {
        ProgramIndex index = new ProgramIndex(List.of(new ProgramFunction(0x10, 0x100, 9, "outer"), new ProgramFunction(0x20, 4, 1, "inner")), new ProgramOutline(), Map.of(), false);
        assertEquals("inner", index.functionAt(0x22).label());
        assertEquals("outer", index.functionAt(0x30).label());
    }
}
