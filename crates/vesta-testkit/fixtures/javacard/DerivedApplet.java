package vesta.demo;

public final class DerivedApplet extends CounterApplet {
    private byte step;

    private DerivedApplet() {
        super((short)0x0123);
        step = 5;
    }

    protected short increment() {
        return step;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new DerivedApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }
}
