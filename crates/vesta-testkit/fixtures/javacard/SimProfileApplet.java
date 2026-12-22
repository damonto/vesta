package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import sim.toolkit.MEProfile;

public final class SimProfileApplet extends Applet {
    public static void install(byte[] buffer, short offset, byte length) {
        new SimProfileApplet().register(buffer, (short)(offset + 1), buffer[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte index = buffer[2];
        boolean bit = MEProfile.check(index);
        boolean wide = MEProfile.check((short) index);
        buffer[0] = (byte) (bit && wide ? 1 : 0);
        buffer[1] = (byte) (MEProfile.check(buffer, (short) 0, (short) 1) ? 1 : 0);
        Util.setShort(buffer, (short) 2, MEProfile.getValue((short) 15, (short) 0));
        short end = MEProfile.copy((short) 0, buffer, (short) 4, (short) 3);
        apdu.setOutgoingAndSend((short) 0, end);
    }
}
