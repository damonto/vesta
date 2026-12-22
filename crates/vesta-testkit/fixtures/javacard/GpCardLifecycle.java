package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import org.globalplatform.GPSystem;

public final class GpCardLifecycle extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new GpCardLifecycle().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            buffer[0] = (byte)(GPSystem.lockCard() ? 1 : 0);
            break;
        case 0x41:
            buffer[0] = (byte)(GPSystem.terminateCard() ? 1 : 0);
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        buffer[1] = GPSystem.getCardState();
        buffer[2] = GPSystem.getCardContentState();
        command.setOutgoingAndSend((short)0, (short)3);
    }
}
