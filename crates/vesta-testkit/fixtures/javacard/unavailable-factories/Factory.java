package vesta.demo;

import javacard.framework.*;
import javacard.security.*;

public final class Factory extends Applet {
    public static void install(byte[] data, short off, byte len) {
        new Factory().register(data, (short)(off + 1), data[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte ins = apdu.getBuffer()[1];
        try {
            if (ins == 1) KeyAgreement.getInstance((byte)127, false);
            else if (ins == 2) MessageDigest.getInitializedMessageDigestInstance((byte)127, false);
            else new KeyPair((byte)127, (short)128);
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        }
    }
}
