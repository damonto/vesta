package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class TransientCallback extends Applet implements ToolkitInterface {
    private final byte[] scratch = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
    private final byte[] report = new byte[4];

    public static void install(byte[] input, short offset, byte length) {
        new TransientCallback().register(input, (short)(offset + 1), input[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        report[0] = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_RESET)[0];
        try {
            report[1] = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT)[0];
        } catch (SystemException e) {
            report[1] = (byte)e.getReason();
        }
        try {
            scratch[0] = 42;
            report[2] = scratch[0];
        } catch (SecurityException e) {
            report[2] = -1;
        }
        try {
            report[3] = (byte)Util.arrayCopy(scratch, (short)0, report, (short)3, (short)1);
        } catch (SecurityException e) {
            report[3] = -1;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Util.arrayCopy(report, (short)0, apdu.getBuffer(), (short)0, (short)4);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
