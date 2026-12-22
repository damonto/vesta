package vesta.base;

public class Node {
    public static Node[] create(short length) {
        return new Node[length];
    }

    public static Node[] cast(Object candidate) {
        return (Node[])candidate;
    }

    public static boolean matches(Object candidate, Node[] witness) {
        return witness != null && candidate instanceof Node[];
    }

    public Node[] replace(Node[] values, Node value) {
        values[0] = value;
        return values;
    }

    public static Node first(Node[] values) {
        return values[0];
    }
}
