package vesta.demo;

import javacard.framework.*;

public final class FrameworkReasonApplet extends Applet {
    private final CardException checked = new CardException((short)0x1234);
    private final CardRuntimeException unchecked = new CardRuntimeException((short)0xfedc);

    public static void install(byte[] data, short offset, byte length) {
        new FrameworkReasonApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short value = Util.getShort(b, (short)2);
        short caught = 0;
        switch (b[1]) {
        case 0x40:
            break;
        case 0x41:
            JCSystem.beginTransaction();
            checked.setReason(value);
            unchecked.setReason((short)~value);
            JCSystem.abortTransaction();
            break;
        case 0x42:
            try {
                throw checked;
            } catch (CardException e) {
                if (e != checked) ISOException.throwIt((short)0x6f01);
                caught = e.getReason();
            }
            break;
        case 0x43:
            try {
                if (b[2] == 1) APDUException.throwIt(value);
                else if (b[2] == 2) TransactionException.throwIt(value);
                else SystemException.throwIt(value);
            } catch (APDUException e) {
                if (b[2] != 1) ISOException.throwIt((short)0x6f02);
                caught = e.getReason();
            } catch (TransactionException e) {
                if (b[2] != 2) ISOException.throwIt((short)0x6f03);
                caught = e.getReason();
            } catch (SystemException e) {
                if (b[2] == 1 || b[2] == 2) ISOException.throwIt((short)0x6f04);
                caught = e.getReason();
            }
            break;
        case 0x44:
            CardRuntimeException child;
            switch (b[2]) {
            case 1: child = new APDUException(value); break;
            case 2: child = new PINException(value); break;
            case 3: child = new SystemException(value); break;
            case 4: child = new TransactionException(value); break;
            default: child = new ISOException(value);
            }
            try {
                throw child;
            } catch (CardRuntimeException e) {
                if (e != child) ISOException.throwIt((short)0x6f05);
                caught = e.getReason();
            }
            break;
        case 0x45:
            UserException user = b[2] == 0 ? new UserException() : new UserException(value);
            try {
                throw user;
            } catch (UserException e) {
                if (e != user) ISOException.throwIt((short)0x6f06);
                caught = e.getReason();
            }
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        Util.setShort(b, (short)0, checked.getReason());
        Util.setShort(b, (short)2, unchecked.getReason());
        Util.setShort(b, (short)4, caught);
        apdu.setOutgoingAndSend((short)0, (short)6);
    }
}
