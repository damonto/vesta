package vesta.demo;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.Cipher;
import javacardx.security.SensitiveResult;

public final class HmacKeyApplet extends Applet {
    private final HMACKey saved = (HMACKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_HMAC, (short)1024, false);
    private final HMACKey temporary = (HMACKey)KeyBuilder.buildKey(
        KeyBuilder.ALG_TYPE_HMAC, JCSystem.MEMORY_TYPE_TRANSIENT_RESET, (short)512, false);

    private Signature mac = Signature.getInstance(Signature.ALG_HMAC_SHA_256, false);

    public static void install(byte[] data, short offset, byte length) {
        new HmacKeyApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        HMACKey key = b[2] == 0 ? saved : temporary;
        short n;
        try {
            switch (b[1]) {
                case 0x10:
                    n = apdu.setIncomingAndReceive();
                    key.setKey(b, apdu.getOffsetCdata(), n);
                    return;
                case 0x11:
                    n = key.getKey(b, (short)1);
                    b[0] = (byte)n;
                    apdu.setOutgoingAndSend((short)0, n < 0 ? (short)129 : (short)(n + 1));
                    return;
                case 0x12:
                    b[0] = key.getType();
                    Util.setShort(b, (short)1, key.getSize());
                    b[3] = (byte)(key.isInitialized() ? 1 : 0);
                    apdu.setOutgoingAndSend((short)0, (short)4);
                    return;
                case 0x13:
                    n = apdu.setIncomingAndReceive();
                    JCSystem.beginTransaction();
                    key.setKey(b, apdu.getOffsetCdata(), n);
                    JCSystem.abortTransaction();
                    return;
                case 0x14:
                    key.clearKey();
                    return;
                case 0x20:
                    mac = Signature.getInstance(b[3], false);
                    return;
                case 0x21:
                    mac.init(key, b[3]);
                    return;
                case 0x22:
                case 0x26:
                    n = apdu.setIncomingAndReceive();
                    if (b[1] == 0x26) JCSystem.beginTransaction();
                    mac.update(b, apdu.getOffsetCdata(), n);
                    if (b[1] == 0x26) JCSystem.abortTransaction();
                    return;
                case 0x23:
                    n = apdu.setIncomingAndReceive();
                    n = mac.sign(b, apdu.getOffsetCdata(), n, b, (short)0);
                    SensitiveResult.assertEquals(n);
                    apdu.setOutgoingAndSend((short)0, n);
                    return;
                case 0x24:
                    n = apdu.setIncomingAndReceive();
                    short msg = b[3];
                    short off = apdu.getOffsetCdata();
                    boolean valid = mac.verify(b, off, msg, b, (short)(off+msg), (short)(n-msg));
                    if (valid) SensitiveResult.assertTrue();
                    else SensitiveResult.assertFalse();
                    b[0] = (byte)(valid ? 1 : 0);
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x25:
                    b[0] = mac.getAlgorithm();
                    b[1] = mac.getMessageDigestAlgorithm();
                    b[2] = mac.getCipherAlgorithm();
                    b[3] = mac.getPaddingAlgorithm();
                    b[4] = (byte)mac.getLength();
                    apdu.setOutgoingAndSend((short)0, (short)5);
                    return;
                case 0x27:
                    mac = Signature.getInstance(b[3], Signature.SIG_CIPHER_HMAC, Cipher.PAD_NULL, false);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
