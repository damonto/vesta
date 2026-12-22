package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.TerminalProfile;
import uicc.toolkit.ToolkitException;

public final class TerminalProfileApplet extends Applet {
    private final byte[] saved = new byte[4];

    private short installationValue;

    public static void install(byte[] b, short off, byte len) {
        TerminalProfileApplet app = new TerminalProfileApplet();
        try {
            app.installationValue = TerminalProfile.getValue((short)15, (short)0);
        } catch (ToolkitException e) {
            if (e.getReason() != ToolkitException.TERMINAL_PROFILE_NOT_AVAILABLE) throw e;
            app.installationValue = (short)-1;
        }
        app.register(b, (short)(off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            short n;
            switch (b[1]) {
                case 0x46:
                    Util.setShort(b, (short)0, installationValue);
                    apdu.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x41:
                    b[0] = (byte)(TerminalProfile.check(b[2]) ? 1 : 0);
                    break;
                case 0x42:
                    b[0] = (byte)(TerminalProfile.check(Util.getShort(b, (short)2)) ? 1 : 0);
                    break;
                case 0x43:
                    n = apdu.setIncomingAndReceive();
                    b[0] = (byte)(TerminalProfile.check(b, apdu.getOffsetCdata(), n) ? 1 : 0);
                    break;
                case 0x44:
                    Util.setShort(b, (short)0, TerminalProfile.getValue(b[2], b[3]));
                    apdu.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x45:
                    if (b[3] != 0) JCSystem.beginTransaction();
                    n = TerminalProfile.copy(b[2], saved, (short)1, (short)3);
                    if (b[3] != 0) JCSystem.abortTransaction();
                    Util.arrayCopyNonAtomic(saved, (short)0, b, (short)0, n);
                    apdu.setOutgoingAndSend((short)0, n);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
            apdu.setOutgoingAndSend((short)0, (short)1);
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
