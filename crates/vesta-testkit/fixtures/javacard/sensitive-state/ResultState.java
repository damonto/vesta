package vesta.result;

import javacard.framework.*;
import javacard.security.Checksum;
import javacard.security.MessageDigest;
import javacardx.security.SensitiveResult;

public final class ResultState extends Applet {
    private final OwnerPIN pin = new OwnerPIN((byte)3, (byte)4);
    private final byte[] data = new byte[48];
    private AID self;

    public static void install(byte[] params, short off, byte len) {
        new ResultState().register(params, (short)(off + 1), params[off]);
    }

    private void checkEntry() {
        try {
            SensitiveResult.assertZero();
            ISOException.throwIt((short)0x6F11);
        } catch (SecurityException expected) { }
        try {
            SensitiveResult.assertFalse();
            ISOException.throwIt((short)0x6F12);
        } catch (SecurityException expected) { }
        try {
            SensitiveResult.assertEquals(self);
            ISOException.throwIt((short)0x6F13);
        } catch (SecurityException expected) { }
        try {
            SensitiveResult.assertEquals((short)2);
            ISOException.throwIt((short)0x6F14);
        } catch (SecurityException expected) { }
    }

    private void arrays() {
        short n = Util.arrayFill(data, (short)2, (short)1, (byte)7);
        SensitiveResult.assertEquals(n);
        n = Util.arrayFillNonAtomic(data, (short)1, (short)1, (byte)7);
        SensitiveResult.assertEquals(n);
        n = Util.arrayCopy(data, (short)1, data, (short)3, (short)1);
        SensitiveResult.assertEquals(n);
        n = Util.arrayCopyNonAtomic(data, (short)1, data, (short)4, (short)1);
        SensitiveResult.assertEquals(n);
        Util.arrayCompare(data, (short)1, data, (short)2, (short)1);
        SensitiveResult.assertZero();
    }

    private void identities() {
        self = JCSystem.getAID();
        SensitiveResult.assertEquals(self);
        byte size = self.getBytes(data, (short)0);
        self.equals(data, (short)0, size);
        SensitiveResult.assertTrue();
        self.partialEquals(data, (short)0, (byte)5);
        SensitiveResult.assertTrue();
        self.RIDEquals(self);
        SensitiveResult.assertTrue();
        self.equals((Object)null);
        SensitiveResult.assertFalse();
        JCSystem.lookupAID(data, (short)0, size);
        SensitiveResult.assertEquals(self);
    }

    private void pins() {
        pin.update(data, (short)0, (byte)1);
        PIN iface = pin;
        iface.getTriesRemaining();
        SensitiveResult.assertEquals((short)3);
        iface.check(data, (short)0, (byte)1);
        SensitiveResult.assertTrue();
        iface.isValidated();
        SensitiveResult.assertTrue();
        pin.reset();
        pin.isValidated();
        SensitiveResult.assertFalse();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        checkEntry();
        switch (apdu.getBuffer()[1]) {
        case 1:
            arrays();
            break;
        case 2:
            identities();
            break;
        case 3:
            pins();
            break;
        case 4:
            MessageDigest digest = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);
            digest.doFinal(data, (short)0, (short)1, data, (short)8);
            SensitiveResult.assertEquals((short)20);
            Checksum crc = Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, false);
            crc.doFinal(data, (short)0, (short)1, data, (short)8);
            SensitiveResult.assertEquals((short)2);
            break;
        case 5:
            arrays();
            try {
                Util.arrayCopy(null, (short)0, data, (short)0, (short)1);
                ISOException.throwIt((short)0x6F15);
            } catch (NullPointerException expected) { }
            checkEntry();
            break;
        case 6:
            arrays();
            ISOException.throwIt((short)0x6401);
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
