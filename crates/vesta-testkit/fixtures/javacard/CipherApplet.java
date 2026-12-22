package vesta.demo;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.Cipher;
import javacardx.security.SensitiveResult;

public final class CipherApplet extends Applet {
    private final AESKey key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short)128, false);
    private final Cipher cbc = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
    private final Cipher ecb = Cipher.getInstance(Cipher.CIPHER_AES_ECB, Cipher.PAD_NOPAD, false);

    private final Cipher ctr = Cipher.getInstance(Cipher.ALG_AES_CTR, false);
    private final Cipher cfb = Cipher.getInstance(Cipher.CIPHER_AES_CFB, Cipher.PAD_NULL, false);

    private Cipher padded;
    private DESKey desKey;
    private final Cipher desEcb = Cipher.getInstance(Cipher.ALG_DES_ECB_NOPAD, false);
    private final Cipher desCbc = Cipher.getInstance(Cipher.CIPHER_DES_CBC, Cipher.PAD_NOPAD, false);

    public static void install(byte[] b, short o, byte l) { new CipherApplet().register(b, (short)(o + 1), b[o]); }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        byte ins = b[1];
        Cipher c = b[2] == 0 ? cbc : b[2] == 1 ? ecb : b[2] == 2 ? ctr : b[2] == 3 ? cfb : b[2] == 4 ? desEcb : b[2] == 5 ? desCbc : padded;
        byte mode = b[3];
        short n;
        try {
            switch (ins) {
                case 0x1a:
                    padded = Cipher.getInstance(b[3], false);
                    return;
                case 0x1b:
                    padded = Cipher.getInstance(b[3], Cipher.PAD_ISO9797_M1, false);
                    return;
                case 0x10:
                    if (apdu.setIncomingAndReceive() != 16) ISOException.throwIt((short)0x6700);
                    key.setKey(b, (short)5);
                    return;
                case 0x17:
                    n = apdu.setIncomingAndReceive();
                    desKey = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES, (short)(n * 8), false);
                    desKey.setKey(b, (short)5);
                    return;
                case 0x18:
                    c.init(desKey, mode);
                    return;
                case 0x19:
                    n = apdu.setIncomingAndReceive();
                    c.init(desKey, mode, b, (short)5, n);
                    return;
                case 0x11:
                    c.init(key, mode);
                    return;
                case 0x12:
                    n = apdu.setIncomingAndReceive();
                    c.init(key, mode, b, (short)5, n);
                    return;
                case 0x13:
                case 0x14:
                case 0x16:
                    n = b[4] == 0 ? 0 : apdu.setIncomingAndReceive();
                    if (ins == 0x16) JCSystem.beginTransaction();
                    n = ins == 0x14 ? c.doFinal(b, (short)5, n, b, (short)5)
                        : c.update(b, (short)5, n, b, (short)5);
                    SensitiveResult.assertEquals(n);
                    if (ins == 0x16) JCSystem.abortTransaction();
                    if (n != 0) apdu.setOutgoingAndSend((short)5, n);
                    return;
                case 0x15:
                    b[0] = c.getAlgorithm();
                    b[1] = c.getCipherAlgorithm();
                    b[2] = c.getPaddingAlgorithm();
                    apdu.setOutgoingAndSend((short)0,(short)3);
                    return;
                default: ISOException.throwIt((short)0x6d00);
            }
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
