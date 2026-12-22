package vesta.demo;

import javacard.framework.*;
import org.globalplatform.Application;

public final class PersonalizationContext extends Applet implements Application {
    private byte reason;

    public static void install(byte[] args, short offset, byte length) {
        new PersonalizationContext().register(args, (short)(offset + 1), args[offset]);
    }

    public void processData(byte[] block, short offset, short length) {
        try {
            JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
            reason = 0;
        } catch (SystemException e) {
            reason = (byte)e.getReason();
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        apdu.getBuffer()[0] = reason;
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
