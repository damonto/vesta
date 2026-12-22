package vesta.demo;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

public final class UninstallApplet extends UninstallBase {
    private static AID owner;
    private static AID retained;
    private static byte attempts;
    private static byte lastChannel;

    public static void install(byte[] params, short offset, byte length) {
        new UninstallApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void uninstall() {
        super.uninstall();
        attempts++;
        lastChannel = JCSystem.getAssignedChannel();
        if (owner == JCSystem.getAID()) owner = null;
        JCSystem.beginTransaction();
        attempts += 32;
        ISOException.throwIt((short)0x6f01);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            owner = JCSystem.getAID();
            if (buffer[ISO7816.OFFSET_P1] != 0) retained = owner;
            return;
        case 0x41:
            retained = null;
            return;
        case 0x42:
            buffer[0] = attempts;
            buffer[1] = lastChannel;
            buffer[2] = (byte)(owner == null ? 0 : 1);
            buffer[3] = (byte)(retained == null ? 0 : 1);
            buffer[4] = Cleanup.calls;
            apdu.setOutgoingAndSend((short)0, (short)5);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
