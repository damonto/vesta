package vesta.demo;

import javacard.framework.*;
import javacard.security.*;

public final class DesMacApplet extends Applet {
    private DESKey key;
    private Signature mac;

    public static void install(byte[] params, short offset, byte length) {
        new DesMacApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n = b[4] == 0 ? 0 : apdu.setIncomingAndReceive();
        short start = (short)5;
        try {
            switch (b[1]) {
                case 0x10:
                    key = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES, (short)(n * 8), false);
                    key.setKey(b, start);
                    return;
                case 0x11:
                    mac = Signature.getInstance(b[2], false);
                    mac.init(key, b[3]);
                    return;
                case 0x12:
                    mac = Signature.getInstance(MessageDigest.ALG_NULL, b[2], b[3], false);
                    mac.init(key, Signature.MODE_SIGN);
                    return;
                case 0x13:
                    mac.init(key, b[3], b, start, n);
                    return;
                case 0x14:
                    mac.update(b, start, n);
                    return;
                case 0x15:
                    n = mac.sign(b, start, n, b, (short)0);
                    apdu.setOutgoingAndSend((short)0, n);
                    return;
                case 0x16:
                    short size = mac.getLength();
                    short length = (short)(n - size);
                    b[0] = (byte)(mac.verify(b, start, length, b, (short)(start + length), size) ? 1 : 0);
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (CryptoException error) {
            ISOException.throwIt((short)(0x6f00 | error.getReason()));
        }
    }
}
