package vesta.fieldbridge;

import vesta.basefield.Counter;

public final class Bridge {
    private static short calls;

    public static short next() {
        ++calls;
        return ++Counter.value;
    }

    public static short current() {
        return Counter.current();
    }

    public static short calls() {
        return calls;
    }
}
