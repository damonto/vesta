package vesta.nullclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.reader.Reader;

public final class NullClient extends Applet {
    public static void install(byte[] data, short off, byte len) {
        new NullClient().register(data, (short)(off + 1), data[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        short result;
        try {
            result = Reader.read(null);
        } catch (NullPointerException expected) {
            result = 99;
        }
        Util.setShort(apdu.getBuffer(), (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
