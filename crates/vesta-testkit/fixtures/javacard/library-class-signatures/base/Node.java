package vesta.base;

public class Node {
    private short value;
    public Node write(Node target, short n) { target.value = n; return target; }
    public static short read(Node target) { return target.value; }

    public static Node identity(Node value) { return value; }
    public Node choose(Node value) { return value; }
    public static Tag tag(Tag value) { return keep(value); }
    private static Tag keep(Tag value) { return value; }

    public Node receiver() { return this; }
}
