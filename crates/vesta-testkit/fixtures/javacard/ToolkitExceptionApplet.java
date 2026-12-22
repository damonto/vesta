package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.ToolkitException;

final class LocalToolkitException extends ToolkitException {
    final short marker;

    LocalToolkitException(short reason) {
        super(reason);
        marker = (short)0x7e01;
    }
}

public final class ToolkitExceptionApplet extends Applet {
    private final ToolkitException base = new ToolkitException((short)0x1357);
    private final LocalToolkitException child = new LocalToolkitException((short)0x2468);

    public static void install(byte[] data, short offset, byte length) {
        new ToolkitExceptionApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x40:
            break;
        case 0x41:
            base.setReason(Util.getShort(b, (short)2));
            break;
        case 0x42:
            try {
                try {
                    throw child;
                } catch (LocalToolkitException e) {
                    if (e != child) ISOException.throwIt((short)0x6f01);
                    e.setReason(Util.getShort(b, (short)2));
                    throw e;
                }
            } catch (ToolkitException e) {
                if (e != child || e == base) ISOException.throwIt((short)0x6f02);
            }
            break;
        case 0x43:
            try {
                ToolkitException.throwIt(Util.getShort(b, (short)2));
            } catch (CardRuntimeException e) {
                if (e == base || e == child || e.getReason() != Util.getShort(b, (short)2))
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
