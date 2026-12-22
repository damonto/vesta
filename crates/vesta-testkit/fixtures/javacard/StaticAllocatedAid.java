package vesta.demo;

import javacard.framework.*;
import javacardx.security.SensitiveResult;

public final class StaticAllocatedAid extends Applet {
    private static AID root;
    private AID kept;

    public static void install(byte[] params, short offset, byte length) {
        new StaticAllocatedAid().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            kept = new AID(b, (short)0, (byte)5);
            root = kept;
            return;
        case 0x41:
            JCSystem.beginTransaction();
            AID original = root;
            root = new AID(b, (short)0, (byte)5);
            JCSystem.abortTransaction();
            if (original != root) ISOException.throwIt((short)0x6984);
            kept = original;
            return;
        case 0x42:
            b[0] = (byte)(root == kept ? 1 : 0);
            Object candidate = root;
            b[1] = (byte)(candidate.equals(kept) ? 1 : 0);
            SensitiveResult.assertTrue();
            candidate.equals(null);
            SensitiveResult.assertFalse();
            byte len = root.getBytes(b, (short)2);
            apdu.setOutgoingAndSend((short)0, (short)(2 + len));
            return;
        case 0x43:
            root = kept;
            return;
        case 0x44:
            short count = apdu.setIncomingAndReceive();
            try {
                kept = new AID(b, apdu.getOffsetCdata(), (byte)count);
            } catch (SystemException error) {
                ISOException.throwIt((short)(0x6a00 | error.getReason()));
            }
            return;
        case 0x45:
            byte[] dest = new byte[16];
            Util.arrayFillNonAtomic(dest, (short)0, (short)16, (byte)0x55);
            try {
                if (b[ISO7816.OFFSET_P1] == 0) {
                    kept.getBytes(dest, b[ISO7816.OFFSET_P2]);
                } else {
                    kept.getPartialBytes((short)1, dest, b[ISO7816.OFFSET_P2], (byte)0);
                }
                b[0] = 0;
            } catch (ArrayIndexOutOfBoundsException expected) {
                b[0] = 1;
            }
            Util.arrayCopyNonAtomic(dest, (short)0, b, (short)1, (short)16);
            apdu.setOutgoingAndSend((short)0, (short)17);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
