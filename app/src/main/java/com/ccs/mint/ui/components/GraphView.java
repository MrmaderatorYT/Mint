package com.ccs.mint.ui.components;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.text.StaticLayout;
import android.text.TextPaint;
import android.text.TextUtils;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Draws a directed graph: either one function's control flow or the whole
 * program's call graph.
 *
 * <p>Layout is layered — depth downwards, siblings across — because both graphs are
 * read the same way: start at the top and follow the arrows. The previous version
 * placed nodes in two fixed columns, which is not a layout at all; it happened to
 * look plausible for a four-block function and degenerates into a single 1,400-row
 * column once a real binary is loaded.
 *
 * <p>Cycles are expected, not exceptional: every loop is a back edge and recursion
 * is a cycle in the call graph. They are found during layering and drawn in a
 * different colour, so a loop is visible rather than being a line that happens to
 * point upwards.
 *
 * <p>Colours come from the theme. Hard-coding them, as this view used to, means the
 * graph stays dark when the rest of the app turns light.
 */
public final class GraphView extends View {

    /** A vertex. {@code address} is what the caller navigates to when it is tapped. */
    public static final class Node {
        public final int id;
        public final String label;
        public final List<Integer> successors = new ArrayList<>();
        public long address = -1;
        /** The instructions of a block, one on each line, and their addresses. Without them the label stands alone. */
        @Nullable public CharSequence code;
        @Nullable public long[] addresses;

        float x, y, width, height;
        int layer = -1;
        /** The label, shortened when it is too long for the node. */
        private CharSequence title = "";
        @Nullable private StaticLayout text;

        public Node(int id, String label) {
            this.id = id;
            this.label = label;
        }
    }

    /** Called when a node is tapped, if it carries an address. */
    public interface OnNodeClickListener {
        void onNodeClick(@NonNull Node node);
    }

    /** Touches on a detailed graph. The address is that of the touched instruction, or that of the node. */
    public interface OnDetailListener {
        void onClick(@NonNull Node node, long address);
        /** A long touch or a right click at a place on the screen. */
        void onMenu(@NonNull Node node, long address, float x, float y);
    }

    /** What part of the graph is on the screen: the point in the middle of the view, and how large it is drawn. */
    public record Position(float zoom, float x, float y) {}

    /** The straight part of an edge that goes past the nodes between its ends. */
    private record Lane(Node target, float x, float top, float bottom) {}

    /**
     * Zoom low enough that labels are unreadable anyway. Below it the text is
     * skipped, which is what keeps a few thousand nodes drawable at 60fps: measuring
     * and rasterising glyphs dominates everything else in this view.
     */
    private static final float LABEL_ZOOM = 0.55f;
    /** From this zoom on a graph that fits into the window is also comfortable to read. */
    private static final float READABLE_ZOOM = 0.75f;

    /**
     * A very wide layer is wrapped into several rows rather than drawn as one line.
     * A stripped library puts most of its functions at the same depth, and a single
     * row of two thousand boxes is a horizontal scroll nobody completes.
     */
    private static final int LAYER_ASPECT = 3;

    /** With more edges nobody follows a single one, and to look for a free way for each of them takes too long. */
    private static final int MOST_ROUTED = 1_600;

    /** Wider than any row, because a row that wraps would shift the ones after it. */
    private static final int NO_WRAP = 1 << 16;

    private static final float MIN_ZOOM = 0.02f;
    private static final float MAX_ZOOM = 6f;

    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint edge = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint backEdge = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint here = new Paint();
    private final TextPaint label = new TextPaint(Paint.ANTI_ALIAS_FLAG);

    private final List<Node> nodes = new ArrayList<>();
    private final Map<Integer, Node> byId = new HashMap<>();
    /**
     * Edges that close a cycle: loops in a CFG, recursion in a call graph. Keyed as
     * {@code source << 32 | target} and built once during layering — the draw path
     * needs the same answer sixty times a second and must not recompute it.
     */
    private final java.util.Set<Long> backEdges = new java.util.HashSet<>();
    private final List<List<Node>> layers = new ArrayList<>();
    /** The edges that do not go straight to their target, with the same keys. */
    private final Map<Long, Lane> lanes = new HashMap<>();

    private final ScaleGestureDetector scaleDetector;
    private final GestureDetector tapDetector;
    private final RectF box = new RectF();
    private final Path path = new Path();

    private float zoom = 1f;
    private float panX;
    private float panY;
    private float lastX;
    private float lastY;
    private boolean dragging;
    private boolean fitPending;
    /** What the next drawing shows instead of the whole graph, or null. */
    @Nullable
    private Position kept;
    /** The current node, or null, and the current instruction in it. */
    @Nullable
    private Node focused;
    private long focusedAddress = -1;
    /** The current node was asked for, so it goes to the middle also when the whole graph is readable. */
    private boolean asked;

    private float graphWidth;
    private float graphHeight;

    private final float density;
    private float nodeHeight;
    private final float gapX;
    private final float gapY;
    private final float padding;
    private final float minNodeWidth;
    private float maxNodeWidth;
    private float lineHeight;

    private int surface;
    private int nodeFill;
    private int nodeStroke;
    private int nodeText;
    private int edgeColour;
    private int backEdgeColour;

    @Nullable
    private OnNodeClickListener nodeClickListener;
    /**
     * With this listener the graph is detailed: arrows, a free way for every edge, the
     * code in its blocks, and the current instruction marked. Without it the nodes are
     * plain boxes, as the tabs show them.
     */
    @Nullable
    private OnDetailListener details;

    public GraphView(Context context) {
        this(context, null);
    }

    public GraphView(Context context, @Nullable AttributeSet attrs) {
        super(context, attrs);
        density = getResources().getDisplayMetrics().density;
        gapX = 20 * density;
        gapY = 44 * density;
        padding = 24 * density;
        minNodeWidth = 84 * density;
        setCodeFont(android.graphics.Typeface.MONOSPACE, 12);
        fill.setStyle(Paint.Style.FILL);
        stroke.setStyle(Paint.Style.STROKE);
        stroke.setStrokeWidth(Math.max(1f, density));
        edge.setStyle(Paint.Style.STROKE);
        edge.setStrokeWidth(1.6f * density);
        edge.setStrokeCap(Paint.Cap.ROUND);
        backEdge.setStyle(Paint.Style.STROKE);
        backEdge.setStrokeWidth(1.6f * density);
        backEdge.setStrokeCap(Paint.Cap.ROUND);

        readTheme();
        scaleDetector = new ScaleGestureDetector(context, new ScaleListener());
        tapDetector = new GestureDetector(context, new TapListener());
        setWillNotDraw(false);
    }

    public void setOnNodeClickListener(@Nullable OnNodeClickListener listener) {
        nodeClickListener = listener;
    }

    /** Leave space for an address at the chosen size, but still clip long symbols. */
    public void setCodeFont(@NonNull android.graphics.Typeface typeface, int sizeSp) {
        label.setTypeface(typeface);
        label.setTextSize(android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP,
                sizeSp, getResources().getDisplayMetrics()));
        final Paint.FontMetricsInt metrics = label.getFontMetricsInt();
        lineHeight = metrics.descent - metrics.ascent;
        nodeHeight = Math.max(40 * density, label.getFontSpacing() + 12 * density);
        maxNodeWidth = Math.max(150 * density, label.measureText("0x0000000000000000") + 20 * density);
        if (!nodes.isEmpty()) {
            lanes.clear();
            for (Node node : nodes) node.text = null;
            layout();
            fitPending = true;
            invalidate();
        }
    }

    public void setDetailed(@NonNull OnDetailListener listener) {
        details = listener;
        setContextClickable(true);
    }

    /** Replaces the graph and lays it out. Safe to call with an empty list. */
    public void setNodes(@Nullable List<Node> input) {
        nodes.clear();
        byId.clear();
        backEdges.clear();
        lanes.clear();
        focused = null;
        asked = false;
        kept = null;
        if (input != null) nodes.addAll(input);
        for (Node node : nodes) byId.put(node.id, node);
        layout();
        fitPending = true;
        invalidate();
    }

    /** Marks one node and brings it to the middle at a readable size. */
    public void focus(int id) { focus(id, -1); }

    public void focus(int id, long address) {
        focused = byId.get(id);
        focusedAddress = address;
        asked = true;
        kept = null;
        fitPending = true;
        invalidate();
    }

    /** Null for an empty graph, and for one that has not been drawn yet. */
    @Nullable
    public Position position() {
        if (fitPending) return kept;
        if (nodes.isEmpty()) return null;
        return new Position(zoom, (getWidth() / 2f - panX) / zoom, (getHeight() / 2f - panY) / zoom);
    }

    /** Shows the same part of the graph as before, also when the view has another size now. */
    public void restore(@NonNull Position position) {
        kept = position;
        fitPending = true;
        invalidate();
    }

    /** Marks one node, or none for -1. The picture moves only when the node is not on the screen. */
    public void mark(int id, long address) {
        final Node next = byId.get(id);
        final boolean other = next != focused;
        if (!other && address == focusedAddress) return;
        focused = next;
        focusedAddress = address;
        if (next != null && !fitPending) {
            if (other && !isOnScreen(next)) centre(next);
            showLine(next);
        }
        invalidate();
    }

    /** Moves the picture up or down until the current instruction is on the screen. */
    private void showLine(Node node) {
        final int line = zoom < LABEL_ZOOM ? -1 : lineOf(node, focusedAddress);
        if (line < 0) return;
        final float top = (node.y + codeTop() + line * lineHeight) * zoom + panY, bottom = top + lineHeight * zoom;
        if (top < 0) panY -= top;
        else if (bottom > getHeight()) panY += getHeight() - bottom;
    }

    private boolean isOnScreen(Node node) {
        final float left = node.x * zoom + panX, top = node.y * zoom + panY;
        return left + node.width * zoom > 0 && left < getWidth() && top + node.height * zoom > 0 && top < getHeight();
    }

    /** Brings a node to the middle, or its first lines below the upper edge when it is too tall for that. */
    private void centre(Node node) {
        panX = getWidth() / 2f - (node.x + node.width / 2) * zoom;
        panY = getHeight() / 2f - (node.y + node.height / 2) * zoom;
        if (details != null) panY = Math.max(panY, padding - node.y * zoom);
    }

    @NonNull
    public List<Node> nodes() {
        return Collections.unmodifiableList(nodes);
    }

    // ------------------------------------------------------------------- layout

    private void layout() {
        graphWidth = 0;
        graphHeight = 0;
        if (nodes.isEmpty()) return;

        measureNodes();
        assignLayers();
        orderWithinLayers();
        placeNodes();
        if (details != null) routeEdges();
    }

    private void measureNodes() {
        final float column = label.measureText("0"), margins = 20 * density;
        // A detailed graph gives a long name more room, and says when the name still does not fit.
        final float widest = details == null ? maxNodeWidth : 2 * maxNodeWidth;
        for (Node node : nodes) {
            node.title = node.label == null ? "" : node.label;
            float text = label.measureText(node.title, 0, node.title.length());
            if (details != null && text + margins > widest)
                node.title = TextUtils.ellipsize(node.title, label, widest - margins, TextUtils.TruncateAt.END);
            node.width = Math.max(minNodeWidth, Math.min(widest, text + margins));
            node.height = nodeHeight;
            if (node.code == null) continue;
            int lines = 1, longest = 0, start = 0;
            for (int i = 0; i < node.code.length(); i++) {
                if (node.code.charAt(i) != '\n') continue;
                longest = Math.max(longest, i - start);
                start = i + 1;
                lines++;
            }
            longest = Math.max(longest, node.code.length() - start);
            node.width = Math.max(node.width, longest * column + margins);
            node.height = codeTop() + lines * lineHeight + 6 * density;
        }
    }

    /** How far below the upper edge of a node its first instruction is. */
    private float codeTop() { return lineHeight + 10 * density; }

    /**
     * Longest-path layering over the graph with its back edges removed.
     *
     * <p>Back edges are found by depth-first search rather than assumed: an edge
     * that reaches a vertex still on the traversal stack closes a cycle, and
     * layering on it would never terminate. Everything else is relaxed in reverse
     * postorder, which visits each vertex only after its forward predecessors, so a
     * single pass gives the longest path.
     */
    private void assignLayers() {
        final int count = nodes.size();
        final Map<Node, Integer> index = new HashMap<>(count * 2);
        for (int i = 0; i < count; i++) index.put(nodes.get(i), i);

        final byte[] state = new byte[count];  // 0 unvisited, 1 on stack, 2 done
        final int[] order = new int[count];    // reverse postorder
        int filled = count;

        final int[] stack = new int[count];
        final int[] cursor = new int[count];

        for (int root = 0; root < count; root++) {
            if (state[root] != 0) continue;
            int top = 0;
            stack[0] = root;
            cursor[0] = 0;
            state[root] = 1;
            while (top >= 0) {
                final Node node = nodes.get(stack[top]);
                if (cursor[top] < node.successors.size()) {
                    final Integer targetId = node.successors.get(cursor[top]++);
                    final Node target = byId.get(targetId);
                    if (target == null) continue;
                    final Integer at = index.get(target);
                    if (at == null) continue;
                    if (state[at] == 1) {
                        // Closes a cycle. Recorded so it can be drawn, skipped for layering.
                        backEdges.add(key(node.id, target.id));
                    } else if (state[at] == 0) {
                        state[at] = 1;
                        stack[++top] = at;
                        cursor[top] = 0;
                    }
                } else {
                    state[stack[top]] = 2;
                    order[--filled] = stack[top];
                    top--;
                }
            }
        }

        for (Node node : nodes) node.layer = 0;
        for (int i = 0; i < count; i++) {
            final Node node = nodes.get(order[i]);
            for (Integer targetId : node.successors) {
                final Node target = byId.get(targetId);
                if (target == null) continue;
                if (backEdges.contains(key(node.id, targetId))) continue;
                if (target.layer < node.layer + 1) target.layer = node.layer + 1;
            }
        }
    }

    private static long key(int source, int target) {
        return ((long) source << 32) ^ (target & 0xffffffffL);
    }

    /**
     * Orders each layer by the average position of its predecessors.
     *
     * <p>Two sweeps of the barycentre heuristic. It does not minimise crossings —
     * that is NP-hard — but it removes the obvious ones cheaply, and the difference
     * between "some crossings" and "every edge crosses every other" is the
     * difference between a readable graph and a ball of wool.
     */
    private void orderWithinLayers() {
        int depth = 0;
        for (Node node : nodes) depth = Math.max(depth, node.layer);

        layers.clear();
        for (int i = 0; i <= depth; i++) layers.add(new ArrayList<>());
        for (Node node : nodes) layers.get(node.layer).add(node);

        // Predecessors are collected once. Scanning every node's successors per layer
        // instead would make ordering quadratic in the graph, which a call graph over
        // a few thousand functions notices immediately.
        final Map<Integer, List<Integer>> predecessors = new HashMap<>(nodes.size() * 2);
        for (Node source : nodes) {
            for (Integer targetId : source.successors) {
                if (!byId.containsKey(targetId)) continue;
                predecessors.computeIfAbsent(targetId, k -> new ArrayList<>()).add(source.id);
            }
        }

        final Map<Integer, Integer> position = new HashMap<>(nodes.size() * 2);
        for (List<Node> layer : layers) {
            for (int i = 0; i < layer.size(); i++) position.put(layer.get(i).id, i);
        }

        for (int pass = 0; pass < 2; pass++) {
            for (int i = 1; i < layers.size(); i++) {
                final List<Node> layer = layers.get(i);
                if (layer.size() < 2) continue;
                final Map<Integer, Float> weight = new HashMap<>(layer.size() * 2);
                for (Node node : layer) {
                    final List<Integer> from = predecessors.get(node.id);
                    if (from == null || from.isEmpty()) {
                        weight.put(node.id, (float) (int) position.get(node.id));
                        continue;
                    }
                    float sum = 0;
                    int seen = 0;
                    for (Integer sourceId : from) {
                        final Integer at = position.get(sourceId);
                        if (at == null) continue;
                        sum += at;
                        seen++;
                    }
                    weight.put(node.id, seen == 0
                            ? (float) (int) position.get(node.id) : sum / seen);
                }
                Collections.sort(layer, (a, b) -> Float.compare(
                        weight.getOrDefault(a.id, 0f), weight.getOrDefault(b.id, 0f)));
                for (int at = 0; at < layer.size(); at++) position.put(layer.get(at).id, at);
            }
        }
    }

    private void placeNodes() {
        // Nodes are packed by their own widths rather than dropped into a grid whose
        // pitch is the widest label. One long symbol used to set the column width for
        // the entire graph, which made it several times wider than its content and
        // pushed fit-to-view below the zoom where labels are drawn — the graph
        // arrived unreadable, and it looked like a layout bug rather than spacing.
        float y = padding;
        float widest = 0;
        for (List<Node> layer : layers) {
            if (layer.isEmpty()) continue;

            float total = 0, tallest = nodeHeight;
            for (Node node : layer) {
                total += node.width + gapX;
                tallest = Math.max(tallest, node.height);
            }
            final float rowHeight = tallest + gapY * 0.35f;

            // Wrap wide layers into rows so a library whose functions all sit at one
            // depth stays roughly rectangular instead of becoming one endless line.
            final int rows = Math.max(1, (int) Math.round(
                    Math.sqrt(total / (LAYER_ASPECT * rowHeight))));
            final float targetWidth = total / rows;

            float cursor = padding;
            int row = 0;
            for (Node node : layer) {
                if (cursor > padding && cursor + node.width > padding + targetWidth) {
                    ++row;
                    cursor = padding;
                }
                node.x = cursor;
                node.y = y + row * rowHeight;
                cursor += node.width + gapX;
                widest = Math.max(widest, node.x + node.width);
            }
            y += (row + 1) * rowHeight + gapY;
        }
        if (details != null) centreRows(widest);
        graphWidth = widest + padding;
        graphHeight = y + padding;
    }

    /** Gives all rows the same middle, so that a branch leads to both sides. */
    private void centreRows(float right) {
        for (List<Node> layer : layers) {
            for (int from = 0, to; from < layer.size(); from = to) {
                to = from;
                while (to < layer.size() && layer.get(to).y == layer.get(from).y) ++to;
                final Node last = layer.get(to - 1);
                final float shift = (right - last.x - last.width) / 2;
                for (Node node : layer.subList(from, to)) node.x += shift;
            }
        }
    }

    /**
     * Finds a free way for every edge that would run behind a node on its way. A branch
     * over the next block would otherwise disappear behind that block, and the reader
     * would take the graph for a straight line.
     */
    private void routeEdges() {
        int edges = 0;
        for (Node node : nodes) edges += node.successors.size();
        final boolean careful = edges <= MOST_ROUTED;
        final float bend = 20 * density;
        for (Node node : nodes) {
            for (Integer targetId : node.successors) {
                final Node target = byId.get(targetId);
                if (target == null) continue;
                final long key = key(node.id, targetId);
                if (backEdges.contains(key)) {
                    // An edge that closes a loop goes up on the right side.
                    final float low = node.y + node.height - 10 * density, high = target.y + 10 * density;
                    final float turn = Math.min(bend, Math.abs(low - high) / 2);
                    float x = Math.max(node.x + node.width, target.x + target.width) + bend;
                    if (careful) x = freeLane(x, 1, high, low, target, between(node, target, high, low));
                    lanes.put(key, new Lane(target, x, Math.min(high, low) + turn, Math.max(high, low) - turn));
                } else if (careful && target.layer > node.layer + 1) {
                    final float fromX = node.x + node.width / 2, toX = target.x + target.width / 2;
                    final List<Node> between = between(node, target, node.y + node.height, target.y);
                    if (isFree(fromX, node.y + node.height, toX, target.y, between)) continue;
                    float top = target.y, bottom = node.y + node.height;
                    for (Node other : between) {
                        top = Math.min(top, other.y);
                        bottom = Math.max(bottom, other.y + other.height);
                    }
                    final float left = freeLane(Math.min(fromX, toX), -1, top, bottom, target, between);
                    final float right = freeLane(Math.max(fromX, toX), 1, top, bottom, target, between);
                    final boolean nearer = Math.abs(fromX - left) + Math.abs(toX - left) <= Math.abs(right - fromX) + Math.abs(right - toX);
                    lanes.put(key, new Lane(target, nearer ? left : right, top, bottom));
                }
            }
        }
    }

    /** The nodes other than the ends of an edge that reach into its height. */
    private List<Node> between(Node node, Node target, float top, float bottom) {
        final List<Node> found = new ArrayList<>();
        for (Node other : nodes) {
            if (other != node && other != target && other.y < bottom && other.y + other.height > top) found.add(other);
        }
        return found;
    }

    /** True when the direct curve between two points touches none of the nodes. */
    private static boolean isFree(float x1, float y1, float x2, float y2, List<Node> between) {
        // The curve never leaves the space between its ends.
        final float left = Math.min(x1, x2), right = Math.max(x1, x2);
        final List<Node> near = new ArrayList<>();
        for (Node other : between) if (other.x < right && other.x + other.width > left) near.add(other);
        for (int step = 1; step < 32 && !near.isEmpty(); step++) {
            final float t = step / 32f, u = 1 - t, middle = (y1 + y2) / 2;
            final float x = u * u * (1 + 2 * t) * x1 + t * t * (3 - 2 * t) * x2;
            final float y = u * u * u * y1 + 3 * u * t * middle + t * t * t * y2;
            for (Node other : near) {
                if (x > other.x && x < other.x + other.width && y > other.y && y < other.y + other.height) return false;
            }
        }
        return true;
    }

    /** The nearest x on one side where a vertical line meets neither a node nor the line to another target. */
    private float freeLane(float x, int side, float top, float bottom, Node target, List<Node> between) {
        final float clear = 10 * density, apart = 6 * density;
        final FreeLane free = new FreeLane(x, side);
        for (Node other : between) free.take(other.x - clear, other.x + other.width + clear);
        for (Lane lane : lanes.values())
            if (lane.target != target && lane.top < bottom && lane.bottom > top) free.take(lane.x - apart, lane.x + apart);
        return free.find();
    }

    // -------------------------------------------------------------------- paint

    private void readTheme() {
        surface = themeColour(com.google.android.material.R.attr.colorSurface, 0xff121212);
        nodeFill = themeColour(
                com.google.android.material.R.attr.colorSurfaceVariant, 0xff26364d);
        nodeStroke = themeColour(
                com.google.android.material.R.attr.colorOutlineVariant, 0xff3a4a63);
        nodeText = themeColour(
                com.google.android.material.R.attr.colorOnSurfaceVariant, 0xffd7e3f5);
        edgeColour = themeColour(com.google.android.material.R.attr.colorOutline, 0xff6f86a8);
        backEdgeColour = themeColour(
                com.google.android.material.R.attr.colorTertiary, 0xffff8a65);

        fill.setColor(nodeFill);
        stroke.setColor(nodeStroke);
        label.setColor(nodeText);
        edge.setColor(edgeColour);
        backEdge.setColor(backEdgeColour);
        here.setColor(themeColour(
                com.google.android.material.R.attr.colorSecondaryContainer, 0xff2f4a3d));
    }

    private int themeColour(int attribute, int fallback) {
        final TypedValue value = new TypedValue();
        if (!getContext().getTheme().resolveAttribute(attribute, value, true)) return fallback;
        if (value.resourceId != 0) {
            return androidx.core.content.ContextCompat.getColor(getContext(), value.resourceId);
        }
        return value.data;
    }

    @Override
    protected void onConfigurationChanged(android.content.res.Configuration config) {
        // Reached when the system flips light/dark while the view is alive. Without
        // this the graph keeps the palette it was built with and is the only part of
        // the screen that did not change.
        super.onConfigurationChanged(config);
        readTheme();
        invalidate();
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        super.onDraw(canvas);
        canvas.drawColor(surface);
        if (nodes.isEmpty()) return;
        if (fitPending && getWidth() > 0 && getHeight() > 0) {
            fitToView();
            if (kept != null) {
                zoom = kept.zoom;
                panX = getWidth() / 2f - kept.x * zoom;
                panY = getHeight() / 2f - kept.y * zoom;
                kept = null;
            // A graph that is too large to read as a whole starts at the current node.
            } else if (focused != null && (asked || zoom < READABLE_ZOOM)) {
                final float readable = details == null ? 1f : Math.max(LABEL_ZOOM, Math.min(1f, getWidth() / (focused.width + padding)));
                zoom = Math.max(zoom, readable);
                centre(focused);
                showLine(focused);
            }
            fitPending = false;
        }

        canvas.save();
        canvas.translate(panX, panY);
        canvas.scale(zoom, zoom);

        // Viewport in graph coordinates, so offscreen work is skipped rather than
        // handed to the canvas to clip. At a few thousand nodes that is the
        // difference between a smooth pan and a slideshow.
        final float left = -panX / zoom;
        final float top = -panY / zoom;
        final float right = left + getWidth() / zoom;
        final float bottom = top + getHeight() / zoom;

        drawEdges(canvas, left, top, right, bottom);
        drawNodes(canvas, left, top, right, bottom);
        canvas.restore();
    }

    private void drawEdges(Canvas canvas, float left, float top, float right, float bottom) {
        final float inset = 10 * density;
        final boolean arrows = details != null && zoom >= LABEL_ZOOM;
        for (Node node : nodes) {
            for (Integer targetId : node.successors) {
                final Node target = byId.get(targetId);
                if (target == null) continue;
                if (details == null && target == node) {
                    // The usual centre-to-centre curve would be hidden behind this box.
                    final float x = node.x + node.width;
                    final float reach = Math.min(gapX, padding);
                    if (x <= right && x + reach >= left && node.y <= bottom && node.y + node.height >= top)
                        sideArc(canvas, x, node.y + node.height * .75f, node.y + node.height * .25f,
                                reach, backEdge);
                    continue;
                }
                if (details == null && target.layer > node.layer + 1 && node.x == target.x) {
                    // A straight jump over a block in the same column would look identical
                    // to falling through it. Route the jump through the gap on the left.
                    float reach = Math.min(gapX, padding);
                    if (node.x >= left && node.x - reach <= right && node.y <= bottom && target.y + target.height >= top)
                        sideArc(canvas, node.x, node.y + node.height / 2, target.y + target.height / 2,
                                -reach, backEdges.contains(key(node.id, targetId)) ? backEdge : edge);
                    continue;
                }
                final long key = key(node.id, targetId);
                final Lane lane = lanes.get(key);
                final boolean loop = backEdges.contains(key), back = lane != null && loop;
                final float x1 = back ? node.x + node.width : node.x + node.width / 2;
                final float y1 = back ? node.y + node.height - inset : node.y + node.height;
                final float x2 = back ? target.x + target.width : target.x + target.width / 2;
                final float y2 = back ? target.y + inset : target.y;
                final float side = lane == null ? x1 : lane.x;
                if (Math.max(y1, y2) < top || Math.min(y1, y2) > bottom) continue;
                if (Math.max(side, Math.max(x1, x2)) < left || Math.min(side, Math.min(x1, x2)) > right) continue;

                path.reset();
                path.moveTo(x1, y1);
                if (lane == null) {
                    final float midY = (y1 + y2) / 2;
                    path.cubicTo(x1, midY, x2, midY, x2, y2);
                } else if (back) {
                    path.quadTo(lane.x, y1, lane.x, lane.bottom);
                    path.lineTo(lane.x, lane.top);
                    path.quadTo(lane.x, y2, x2, y2);
                } else {
                    final float out = (y1 + lane.top) / 2, in = (lane.bottom + y2) / 2;
                    path.cubicTo(x1, out, lane.x, out, lane.x, lane.top);
                    path.lineTo(lane.x, lane.bottom);
                    path.cubicTo(lane.x, in, x2, in, x2, y2);
                }
                if (details == null && y2 > y1) {
                    final float wing = 4 * density;
                    path.moveTo(x2 - wing, y2 - wing - density);
                    path.lineTo(x2, y2 - density);
                    path.lineTo(x2 + wing, y2 - wing - density);
                }
                final Paint line = loop ? backEdge : edge;
                canvas.drawPath(path, line);
                if (arrows) drawArrow(canvas, x2, y2, back, line);
            }
        }
    }

    private void sideArc(Canvas canvas, float x, float from, float to, float reach, Paint paint) {
        // The curve extends three quarters of the way into the gap beside the box.
        path.reset();
        path.moveTo(x, from);
        path.cubicTo(x + reach, from, x + reach, to, x, to);
        final float tip = x + Math.copySign(density, reach);
        final float wing = 4 * density;
        final float tail = tip + Math.copySign(wing, reach);
        path.moveTo(tail, to - wing);
        path.lineTo(tip, to);
        path.lineTo(tail, to + wing);
        canvas.drawPath(path, paint);
    }

    /** The point of an edge: down into the upper side of a node, or from the right for an edge that goes back. */
    private void drawArrow(Canvas canvas, float x, float y, boolean back, Paint line) {
        final float length = 7 * density, half = 3.5f * density;
        path.reset();
        path.moveTo(x, y);
        path.lineTo(back ? x + length : x - half, back ? y - half : y - length);
        path.lineTo(back ? x + length : x + half, back ? y + half : y - length);
        path.close();
        line.setStyle(Paint.Style.FILL_AND_STROKE);
        canvas.drawPath(path, line);
        line.setStyle(Paint.Style.STROKE);
    }

    private void drawNodes(Canvas canvas, float left, float top, float right, float bottom) {
        final boolean labels = zoom >= LABEL_ZOOM;
        final float radius = 8 * density;
        final float baseline = -(label.ascent() + label.descent()) / 2;
        for (Node node : nodes) {
            if (node.x > right || node.x + node.width < left) continue;
            if (node.y > bottom || node.y + node.height < top) continue;
            box.set(node.x, node.y, node.x + node.width, node.y + node.height);
            canvas.drawRoundRect(box, radius, radius, fill);
            canvas.drawRoundRect(box, radius, radius, node == focused ? backEdge : stroke);
            if (!labels || node.title.length() == 0) continue;
            canvas.save();
            canvas.clipRect(box);
            if (node.code == null) {
                canvas.drawText(node.title, 0, node.title.length(), node.x + 10 * density,
                        node.y + node.height / 2 + baseline, label);
            } else {
                drawCode(canvas, node);
            }
            canvas.restore();
        }
    }

    private void drawCode(Canvas canvas, Node node) {
        canvas.drawText(node.title, 0, node.title.length(), node.x + 10 * density, node.y + lineHeight, label);
        final float first = node.y + codeTop();
        canvas.drawLine(node.x, first - 4 * density, node.x + node.width, first - 4 * density, stroke);
        final int line = node == focused ? lineOf(node, focusedAddress) : -1;
        if (line >= 0) canvas.drawRect(node.x + density, first + line * lineHeight,
                node.x + node.width - density, first + (line + 1) * lineHeight, here);
        if (node.text == null) {
            // Only what has been on the screen gets a layout: a large function has thousands of rows.
            node.text = StaticLayout.Builder.obtain(node.code, 0, node.code.length(), label, NO_WRAP)
                    .setIncludePad(false).build();
        }
        canvas.translate(node.x + 10 * density, first);
        node.text.draw(canvas);
    }

    private static int lineOf(Node node, long address) {
        for (int i = 0; node.addresses != null && i < node.addresses.length; i++) {
            if (node.addresses[i] == address) return i;
        }
        return -1;
    }

    /** Scales and centres so the whole graph is visible when it first appears. */
    private void fitToView() {
        if (graphWidth <= 0 || graphHeight <= 0) return;
        final float scale = Math.min(getWidth() / graphWidth, getHeight() / graphHeight);
        zoom = Math.max(MIN_ZOOM, Math.min(1f, scale));
        panX = (getWidth() - graphWidth * zoom) / 2;
        // Centre a graph that fits, but pin a taller one to the top: starting a deep
        // graph half-scrolled hides its entry, which is where reading begins.
        final float slack = getHeight() - graphHeight * zoom;
        panY = slack > 0 ? slack / 2 : 0f;
    }

    // ------------------------------------------------------------------- input

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        // The menu of the right button is not a touch on the node under it.
        if (details != null && event.getActionMasked() == MotionEvent.ACTION_DOWN && event.isButtonPressed(MotionEvent.BUTTON_SECONDARY)) return false;
        scaleDetector.onTouchEvent(event);
        tapDetector.onTouchEvent(event);
        if (event.getPointerCount() == 1 && !scaleDetector.isInProgress()) {
            switch (event.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    lastX = event.getX();
                    lastY = event.getY();
                    dragging = true;
                    getParent().requestDisallowInterceptTouchEvent(true);
                    break;
                case MotionEvent.ACTION_MOVE:
                    if (dragging) {
                        panX += event.getX() - lastX;
                        panY += event.getY() - lastY;
                        lastX = event.getX();
                        lastY = event.getY();
                        invalidate();
                    }
                    break;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    dragging = false;
                    getParent().requestDisallowInterceptTouchEvent(false);
                    break;
                default:
                    break;
            }
        }
        return true;
    }

    @Override
    public boolean performClick() {
        super.performClick();
        return true;
    }

    @Nullable
    private Node nodeAt(float screenX, float screenY) {
        final float x = (screenX - panX) / zoom;
        final float y = (screenY - panY) / zoom;
        for (Node node : nodes) {
            if (x >= node.x && x <= node.x + node.width
                    && y >= node.y && y <= node.y + node.height) {
                return node;
            }
        }
        return null;
    }

    /** The address of the instruction at a height of the view, or that of the node itself. */
    private long addressAt(Node node, float screenY) {
        if (node.addresses == null || zoom < LABEL_ZOOM) return node.address;
        final int line = (int) Math.floor(((screenY - panY) / zoom - node.y - codeTop()) / lineHeight);
        return line >= 0 && line < node.addresses.length ? node.addresses[line] : node.address;
    }

    private boolean openMenu(float x, float y) {
        final Node node = nodeAt(x, y);
        if (node == null || details == null) return false;
        final int[] corner = new int[2];
        getLocationOnScreen(corner);
        details.onMenu(node, addressAt(node, y), corner[0] + x, corner[1] + y);
        return true;
    }

    /** A right click. */
    @Override
    public boolean performContextClick(float x, float y) {
        return openMenu(x, y) || super.performContextClick(x, y);
    }

    private final class TapListener extends GestureDetector.SimpleOnGestureListener {
        @Override
        public boolean onSingleTapConfirmed(@NonNull MotionEvent event) {
            final Node node = nodeAt(event.getX(), event.getY());
            if (node != null && nodeClickListener != null) {
                performClick();
                nodeClickListener.onNodeClick(node);
                return true;
            }
            if (node != null && details != null) {
                performClick();
                details.onClick(node, addressAt(node, event.getY()));
                return true;
            }
            return false;
        }

        @Override
        public void onLongPress(@NonNull MotionEvent event) {
            if (openMenu(event.getX(), event.getY())) dragging = false;
        }

        @Override
        public boolean onDoubleTap(@NonNull MotionEvent event) {
            fitToView();
            invalidate();
            return true;
        }
    }

    private final class ScaleListener extends ScaleGestureDetector.SimpleOnScaleGestureListener {
        @Override
        public boolean onScale(@NonNull ScaleGestureDetector detector) {
            final float previous = zoom;
            zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, zoom * detector.getScaleFactor()));
            // Keep the point under the fingers still, otherwise pinching drifts the
            // graph away and the user spends the gesture chasing it back.
            final float factor = zoom / previous;
            panX = detector.getFocusX() - (detector.getFocusX() - panX) * factor;
            panY = detector.getFocusY() - (detector.getFocusY() - panY) * factor;
            invalidate();
            return true;
        }
    }
}
