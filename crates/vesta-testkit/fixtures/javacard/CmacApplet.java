package vesta.demo;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.Cipher;
import javacardx.security.SensitiveResult;

public final class CmacApplet extends Applet {
    private Signature mac = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
    private AESKey key;

    public static void install(byte[] data, short offset, byte length) {
        new CmacApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n;
        switch (b[1]) {
            case 0x10:
                n = apdu.setIncomingAndReceive();
                key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short)(n * 8), false);
                key.setKey(b, apdu.getOffsetCdata());
                return;
            case 0x11:
                mac.init(key, b[3]);
                return;
            case 0x12:
                n = apdu.setIncomingAndReceive();
                mac.update(b, apdu.getOffsetCdata(), n);
                return;
            case 0x13:
                n = b[4] == 0 ? 0 : apdu.setIncomingAndReceive();
                n = mac.sign(b, (short)5, n, b, (short)0);
                SensitiveResult.assertEquals(n);
                apdu.setOutgoingAndSend((short)0, n);
                return;
            case 0x14:
                n = apdu.setIncomingAndReceive();
                short at = (short)(apdu.getOffsetCdata() + n - 16);
                boolean valid = mac.verify(b, apdu.getOffsetCdata(), (short)(n - 16), b, at, (short)16);
                if (valid) SensitiveResult.assertTrue();
                else SensitiveResult.assertFalse();
                b[0] = (byte)(valid ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x15:
                mac = Signature.getInstance(MessageDigest.ALG_NULL, Signature.SIG_CIPHER_AES_CMAC128,
                                            Cipher.PAD_ISO9797_M2, false);
                mac.init(key, Signature.MODE_SIGN);
                b[0] = mac.getAlgorithm();
                b[1] = mac.getMessageDigestAlgorithm();
                b[2] = mac.getCipherAlgorithm();
                b[3] = mac.getPaddingAlgorithm();
                b[4] = (byte)mac.getLength();
                apdu.setOutgoingAndSend((short)0, (short)5);
                return;
            case 0x16:
                if (b[2] == 0) {
                    mac = Signature.getInstance(Signature.ALG_AES_MAC_128_NOPAD, false);
                } else {
                    mac = Signature.getInstance(MessageDigest.ALG_NULL, Signature.SIG_CIPHER_AES_MAC128,
                                                Cipher.PAD_NOPAD, false);
                }
                mac.init(key, b[3]);
                return;
            case 0x17:
                n = apdu.setIncomingAndReceive();
                mac.init(key, b[3], b, apdu.getOffsetCdata(), n);
                return;
            case 0x18:
                try {
                    n = b[4] == 0 ? 0 : apdu.setIncomingAndReceive();
                    mac.sign(b, (short)5, n, b, (short)0);
                } catch (CryptoException ex) {
                    ISOException.throwIt((short)(0x6f00 | ex.getReason()));
                }
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
