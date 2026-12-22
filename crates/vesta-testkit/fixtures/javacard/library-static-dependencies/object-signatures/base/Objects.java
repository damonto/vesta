package vesta.base;

public final class Objects {
    private Objects() {}

    public static Object echo(Object value) {
        return value;
    }

    public static Object[] put(Object[] array, Object value) {
        if (array != null) array[0] = value;
        return array;
    }
}
