package vesta.bridge;

import vesta.base.Objects;

public final class Relay {
    private Relay() {}

    public static Object echo(Object value) {
        return Objects.echo(value);
    }

    public static Object[] put(Object[] array, Object value) {
        return Objects.put(array, value);
    }
}
