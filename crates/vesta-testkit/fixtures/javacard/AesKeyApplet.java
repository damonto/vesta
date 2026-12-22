package vesta.demo;

import javacard.framework.*;
import javacard.security.*;

public final class AesKeyApplet extends Applet {
    private Key persistent = KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short)128, false);
    private AESKey reset = (AESKey)KeyBuilder.buildKey(KeyBuilder.ALG_TYPE_AES,
        JCSystem.MEMORY_TYPE_TRANSIENT_RESET, (short)192, false);
    private SecretKey deselect = (SecretKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, (short)256, false);

    private DESKey des = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES, (short)64, false);
    private DESKey twoKey = (DESKey)KeyBuilder.buildKey(KeyBuilder.ALG_TYPE_DES,
        JCSystem.MEMORY_TYPE_TRANSIENT_RESET, (short)128, false);
    private DESKey threeKey = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES_TRANSIENT_DESELECT,
        (short)192, false);

    public static void install(byte[] params, short offset, byte length) {
        new AesKeyApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        byte ins = b[1];
        AESKey key;
        if (b[2] == 0) key = (AESKey)persistent;
        else if (b[2] == 1) key = reset;
        else key = (AESKey)deselect;
        short offset = ISO7816.OFFSET_CDATA;
        short length;
        try {
            if (ins == 0x1a || ins == 0x1b || ins == 0x1c || ins == 0x1d) {
                DESKey other = b[2] == 0 ? des : (b[2] == 1 ? twoKey : threeKey);
                if (ins == 0x1a) {
                    if (apdu.setIncomingAndReceive() != (short)(other.getSize() / 8))
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    other.setKey(b, offset);
                    return;
                }
                if (ins == 0x1c) {
                    b[offset] = other.getType();
                    b[(short)(offset+1)] = KeyBuilder.getMemoryType(other);
                    b[(short)(offset+2)] = (byte)(other.isInitialized() ? 1 : 0);
                    b[(short)(offset+3)] = (byte)(((Object)other instanceof AESKey) ? 1 : 0);
                    length = 4;
                } else if (ins == 0x1d) {
                    other.clearKey();
                    return;
                } else {
                    length = other.getKey(b, offset);
                }
                apdu.setOutgoingAndSend(offset, length);
                return;
            }
            switch (ins) {
                case 0x10:
                    if (apdu.setIncomingAndReceive() != (short)(key.getSize() / 8))
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    key.setKey(b, offset);
                    return;
                case 0x11:
                    length = key.getKey(b, offset);
                    break;
                case 0x12:
                    b[offset] = key.getType();
                    Util.setShort(b, (short)(offset+1), key.getSize());
                    b[(short)(offset+3)] = (byte)(key.isInitialized() ? 1 : 0);
                    b[(short)(offset+4)] = KeyBuilder.getMemoryType(key);
                    length = 5;
                    break;
                case 0x13:
                    key.clearKey();
                    return;
                case 0x14:
                    JCSystem.beginTransaction();
                    key.clearKey();
                    JCSystem.abortTransaction();
                    return;
                case 0x15:
                    key.setKey(b, (short)-1);
                    return;
                case 0x16:
                    key.getKey(null, (short)0);
                    return;
                case 0x17:
                    KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short)80, false);
                    return;
                case 0x18:
                    KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short)128, true);
                    return;
                case 0x19:
                    b[offset] = (byte)(deselect.isInitialized() ? 1 : 0);
                    b[(short)(offset+1)] = persistent.getType();
                    length = 2;
                    break;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                    return;
            }
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
            return;
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            return;
        } catch (NullPointerException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            return;
        }
        apdu.setOutgoingAndSend(offset, length);
    }
}
