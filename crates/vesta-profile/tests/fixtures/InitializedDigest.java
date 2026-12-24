package vesta.initialized;

import javacard.framework.*;
import javacard.security.*;

public final class InitializedDigest extends Applet {
    private InitializedMessageDigest digest;
    private MessageDigest alias;
    private InitializedMessageDigest[] engines;

    public static void install(byte[] data, short offset, byte length) {
        new InitializedDigest().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        try {
            switch (data[1]) {
            case 1:
                digest = MessageDigest.getInitializedMessageDigestInstance(data[2], data[3] != 0);
                alias = digest;
                engines = new InitializedMessageDigest[1];
                engines[0] = digest;
                return;
            case 2:
                apdu.setIncomingAndReceive();
                digest.setInitialDigest(data, (short)5, data[2], data, (short)(5 + data[2]), data[3]);
                return;
            case 3:
                alias.update(data, (short)5, apdu.setIncomingAndReceive());
                return;
            case 4:
                short n = engines[0].doFinal(data, (short)5, apdu.setIncomingAndReceive(), data, (short)0);
                apdu.setOutgoingAndSend((short)0, n);
                return;
            case 5:
                alias.reset();
                return;
            case 6:
                if (!(alias instanceof InitializedMessageDigest) || alias != engines[0] || digest != alias)
                    ISOException.throwIt((short)0x6985);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        }
    }
}
