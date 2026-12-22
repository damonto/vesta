package vesta.demo;

import javacard.framework.*;

public final class AppletCounter extends Applet implements ExportedCounter {
    private short count;

    public static void install(byte[] params, short offset, byte length) {
        new AppletCounter().register(params, (short)(offset + 1), params[offset]);
    }
    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return parameter == 5 ? this : null;
    }
    public short add(short delta) {
        count += delta;
        return count;
    }
    public void process(APDU apdu) {}
}
