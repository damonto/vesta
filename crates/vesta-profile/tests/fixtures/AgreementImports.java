package vesta.agreementimports;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.*;

public final class AgreementImports extends Applet implements KeyEncryption {
    private Cipher keyCipher;
    public void setKeyCipher(Cipher cipher) { keyCipher = cipher; }
    public Cipher getKeyCipher() { return keyCipher; }

    static final class LocalAgreement extends KeyAgreement {
        public byte getAlgorithm() { return (byte)42; }
        public void init(PrivateKey unused) {}
        public short generateSecret(byte[] a, short p, short n, byte[] b, short q) {
            return n;
        }
    }

    public static void install(byte[] p, short o, byte n) {
        new AgreementImports().register(p, (short)(o + 1), p[o]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        KeyAgreement a = b[1] == 1 ? new LocalAgreement() : null;
        KeyEncryption k = b[1] == 3 ? null : this;
        try {
            k.setKeyCipher(null);
            if (k.getKeyCipher() != null) ISOException.throwIt((short)0x6300);
            a.init(null);
            if (a.generateSecret(b, (short)0, (short)7, b, (short)0) == 7)
                ISOException.throwIt((short)(0x6200 + a.getAlgorithm()));
        } catch (NullPointerException expected) {
            ISOException.throwIt((short)(0x6200 + b[1]));
        }
    }
}
