package vesta.relay;
public final class Relay {
    private Relay() {}

    public static short read(short delta) {
        return vesta.meter.Meter.read(delta);
    }
}
