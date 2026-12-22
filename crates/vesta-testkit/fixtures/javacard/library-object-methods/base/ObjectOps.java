package vesta.base;

public class ObjectOps {
    public static Object[] create(short length) {
        return new Object[length];
    }

    public static Object[] replace(Object[] targets, Object value) {
        targets[0] = value;
        return targets;
    }

    public Object first(Object[] targets) {
        return targets[0];
    }
}
