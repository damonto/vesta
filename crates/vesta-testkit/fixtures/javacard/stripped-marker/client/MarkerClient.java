package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import vesta.base.Marker;

public final class MarkerClient extends Applet implements Marker {
    public static void install(byte[] data, short offset, byte length) {
        new MarkerClient().register(data, (short)(offset + 1), data[offset]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Object value = apdu.getBuffer()[2] == 0 ? (Object)this : apdu;
        apdu.getBuffer()[0] = (byte)(value instanceof Marker ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
