package vesta.demo;

public final class InterfaceChild extends ReadingApplet {
    public short read() { return (short)0x1234; }

    public static void install(byte[] args, short offset, byte length) {
        new InterfaceChild().register(args, (short)(offset + 1), args[offset]);
    }
}
