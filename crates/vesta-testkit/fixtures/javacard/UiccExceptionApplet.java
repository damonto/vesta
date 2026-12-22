package vesta.demo;

import javacard.framework.*;
import uicc.access.UICCException;

final class LocalUiccException extends UICCException {
    short marker = (short)0x1234;

    LocalUiccException(short reason) {
        super(reason);
    }

    public short getReason() {
        return (short)(super.getReason() + 1);
    }
}

public final class UiccExceptionApplet extends Applet {
    private final UICCException base = new UICCException((short)0xabcd);
    private final LocalUiccException child = new LocalUiccException((short)0x2345);

    public static void install(byte[] data, short offset, byte length) {
        new UiccExceptionApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short reason = Util.getShort(b, (short)2);
        switch (b[1]) {
        case 0x40:
            break;
        case 0x41:
            JCSystem.beginTransaction();
            base.setReason(reason);
            child.setReason(reason);
            child.marker = reason;
            JCSystem.abortTransaction();
            break;
        case 0x42:
            try {
                try {
                    throw child;
                } catch (UICCException e) {
                    if (e != child || e.getReason() != (short)(reason + 1))
                        ISOException.throwIt((short)0x6f01);
                    throw e;
                }
            } catch (CardRuntimeException e) {
                if (e != child || e == base) ISOException.throwIt((short)0x6f02);
            }
            break;
        case 0x43:
            try {
                UICCException.throwIt(reason);
            } catch (UICCException e) {
                if (e == child || e == base || e.getReason() != reason)
                    ISOException.throwIt((short)0x6f03);
            }
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        Util.setShort(b, (short)0, base.getReason());
        Util.setShort(b, (short)2, child.getReason());
        Util.setShort(b, (short)4, child.marker);
        apdu.setOutgoingAndSend((short)0, (short)6);
    }
}
