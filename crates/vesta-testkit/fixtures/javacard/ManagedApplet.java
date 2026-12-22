package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.security.RandomData;

public final class ManagedApplet extends Applet {
    private static byte count;
    private final byte ordinal;
    private final byte[] nonce = new byte[4];

    private ManagedApplet() {
        ordinal = ++count;
        RandomData.getInstance(RandomData.ALG_SECURE_RANDOM)
                  .generateData(nonce, (short)0, (short)nonce.length);
    }

    public static void install(byte[] data, short offset, byte length) {
        ManagedApplet app = new ManagedApplet();
        short privileges = (short)(offset + 1 + data[offset]);
        if (data[(short)(privileges + 1 + data[privileges])] != 0)
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        app.register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] != 0x40)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        buffer[0] = count;
        buffer[1] = ordinal;
        javacard.framework.Util.arrayCopyNonAtomic(nonce, (short)0, buffer, (short)2, (short)4);
        apdu.setOutgoingAndSend((short)0, (short)6);
    }
}
