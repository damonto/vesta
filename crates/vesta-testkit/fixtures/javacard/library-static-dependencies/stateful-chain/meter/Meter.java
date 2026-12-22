package vesta.meter;
public final class Meter {
    private Meter() {}

    public static short read(short delta) {
        return vesta.counter.Counter.step(delta);
    }
}
