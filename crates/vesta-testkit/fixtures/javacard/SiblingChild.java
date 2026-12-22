package vesta.demo;

public final class SiblingChild extends SiblingFirst {
    public static void install(byte[] params, short offset, byte length) {
        new SiblingChild().register(params, (short)(offset + 1), params[offset]);
    }
}
