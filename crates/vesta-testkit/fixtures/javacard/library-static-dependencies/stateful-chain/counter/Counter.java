package vesta.counter;
public final class Counter {
    public Counter() {}

    private static short total = 19;

    public static short step(short delta) {
        total += delta;
        return total;
    }

    public static Counter[] identity(Counter[] values) {
        return values;
    }
}
