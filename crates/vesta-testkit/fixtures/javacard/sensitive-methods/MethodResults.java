package vesta.sensitive;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.Cipher;
import javacardx.framework.math.BigNumber;
import javacardx.security.SensitiveResult;

public final class MethodResults extends Applet {
    private final byte[] data = new byte[64];

    public static void install(byte[] params, short off, byte len) {
        new MethodResults().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        switch (apdu.getBuffer()[1]) {
        case 1: pins(); break;
        case 2: random(); break;
        case 3: numbers(); break;
        case 4: signature(); break;
        case 5: cipher(); break;
        case 6: digest(); break;
        default: ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void pins() {
        OwnerPINxWithPredecrement pin = (OwnerPINxWithPredecrement)
            OwnerPINBuilder.buildOwnerPIN((byte)4, (byte)4, OwnerPINBuilder.OWNER_PIN_X_WITH_PREDECREMENT);
        pin.update(data, (short)0, (byte)1);
        pin.getTryLimit();
        SensitiveResult.assertEquals((short)4);
        pin.decrementTriesRemaining();
        SensitiveResult.assertEquals((short)3);
        pin.check(data, (short)0, (byte)1);
        SensitiveResult.assertTrue();
    }

    private void random() {
        RandomData r = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        r.getAlgorithm();
        SensitiveResult.assertEquals((short)RandomData.ALG_SECURE_RANDOM);
        r.nextBytes(data, (short)3, (short)5);
        SensitiveResult.assertEquals((short)8);
        RandomData.OneShot once = RandomData.OneShot.open(RandomData.ALG_FAST);
        once.getAlgorithm();
        SensitiveResult.assertEquals((short)RandomData.ALG_FAST);
        once.nextBytes(data, (short)2, (short)5);
        SensitiveResult.assertEquals((short)7);
        once.close();
    }

    private void numbers() {
        BigNumber a = new BigNumber((short)4);
        BigNumber b = new BigNumber((short)4);
        data[0] = 4;
        a.init(data, (short)0, (short)1, BigNumber.FORMAT_HEX);
        data[0] = 2;
        a.compareTo(data, (short)0, (short)1, BigNumber.FORMAT_HEX);
        SensitiveResult.assertPositive();
        b.init(data, (short)0, (short)1, BigNumber.FORMAT_HEX);
        b.compareTo(a);
        SensitiveResult.assertNegative();
    }

    private void signature() {
        AESKey key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        key.setKey(data, (short)0);
        Signature s = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        s.init(key, Signature.MODE_SIGN);
        s.sign(data, (short)0, (short)16, data, (short)32);
        SensitiveResult.assertEquals((short)16);
        try {
            s.signPreComputedHash(data, (short)0, (short)16, data, (short)32);
            ISOException.throwIt((short)0x6F21);
        } catch (CryptoException expected) {
            if (expected.getReason() != CryptoException.ILLEGAL_USE) ISOException.throwIt((short)0x6F22);
        }
        try {
            SensitiveResult.assertEquals((short)16);
            ISOException.throwIt((short)0x6F23);
        } catch (SecurityException expected) { }
        s.init(key, Signature.MODE_VERIFY);
        s.verify(data, (short)0, (short)16, data, (short)32, (short)16);
        SensitiveResult.assertTrue();
        try {
            s.verifyPreComputedHash(data, (short)0, (short)16, data, (short)32, (short)16);
            ISOException.throwIt((short)0x6F24);
        } catch (CryptoException expected) {
            if (expected.getReason() != CryptoException.ILLEGAL_USE) ISOException.throwIt((short)0x6F25);
        }
        try {
            SensitiveResult.assertTrue();
            ISOException.throwIt((short)0x6F26);
        } catch (SecurityException expected) { }
    }

    private void cipher() {
        AESKey key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        key.setKey(data, (short)0);
        Cipher c = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        c.init(key, Cipher.MODE_ENCRYPT);
        short n = c.update(data, (short)0, (short)16, data, (short)32);
        SensitiveResult.assertEquals(n);
        n = c.doFinal(data, (short)0, (short)16, data, (short)32);
        SensitiveResult.assertEquals(n);
    }

    private void digest() {
        MessageDigest.OneShot once = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
        once.doFinal(data, (short)0, (short)1, data, (short)16);
        SensitiveResult.assertEquals((short)32);
        once.close();
    }
}
