package vesta.client;

import javacard.framework.*;
import vesta.base.FieldBase;

public final class StrippedFieldClient extends Applet {
    private byte count;

    private StrippedFieldClient() {}

    public static void install(byte[] b, short off, byte len) {
        new StrippedFieldClient().register(b, (short)(off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        FieldBase peer = new FieldBase();
        peer.word = (short)0x1234;
        peer.wide = 0x56789abc;
        byte[] out = apdu.getBuffer();
        out[0] = ++count;
        Util.setShort(out, (short)1, peer.word);
        Util.setShort(out, (short)3, (short)(peer.wide >>> 16));
        apdu.setOutgoingAndSend((short)0, (short)5);
    }
}
