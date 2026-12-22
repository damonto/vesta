package demo.api;

import javacard.framework.APDU;
import javacard.framework.Applet;

public final class Host extends Applet {
    public static void install(byte[] args, short off, byte n) { new Host().register(args, (short)(off + 1), args[off]); }
    public void process(APDU apdu) {}
}
