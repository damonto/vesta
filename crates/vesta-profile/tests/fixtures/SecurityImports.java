package vesta.securityimports;

import javacard.framework.*;
import javacard.security.*;

public final class SecurityImports extends Applet implements RSAPublicKey {
    public static void install(byte[] p, short o, byte n) {
        new SecurityImports().register(p, (short)(o + 1), p[o]);
    }

    public short getModulus(byte[] b, short o) { return (short)0x6201; }
    public short getExponent(byte[] b, short o) { return (short)0; }
    public void setExponent(byte[] b, short o, short n) {}
    public void setModulus(byte[] b, short o, short n) {}
    public boolean isInitialized() { return true; }
    public void clearKey() {}
    public short getSize() { return (short)0x6203; }
    public byte getType() { return 0; }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == 5 || b[1] == 6) {
            try {
                KeyBuilder.buildKeyWithSharedDomain((byte)127, (byte)0, b[1] == 5 ? this : null, false);
            } catch (CryptoException e) {
                ISOException.throwIt((short)(0x6200 + e.getReason()));
            } catch (NullPointerException e) {
                ISOException.throwIt((short)0x6206);
            }
        }
        if (b[1] == 4) {
            CryptoException created = new CryptoException((short)0x6204);
            try {
                throw created;
            } catch (CryptoException caught) {
                if (caught == created) ISOException.throwIt(caught.getReason());
            }
        }
        if (b[1] == 3) {
            Key base = this;
            ISOException.throwIt(base.getSize());
        }
        RSAPublicKey key = b[1] == 1 ? this : null;
        try {
            ISOException.throwIt(key.getModulus(b, (short)0));
        } catch (NullPointerException expected) {
            ISOException.throwIt((short)0x6202);
        }
    }
}
