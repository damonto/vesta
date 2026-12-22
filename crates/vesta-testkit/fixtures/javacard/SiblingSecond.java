package vesta.demo;

import javacard.framework.*;

public final class SiblingSecond extends Applet {
    private short count = (short)0x1200;

    public static void install(byte[] params, short offset, byte length) {
        new SiblingSecond().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x42) {
            JCSystem.beginTransaction();
            SiblingFirst.shared = (short)-1;
            JCSystem.abortTransaction();
            count++;
        }
        buffer[0] = 2;
        Util.setShort(buffer, (short)1, count);
        Util.setShort(buffer, (short)3, SiblingFirst.readShared());
        apdu.setOutgoingAndSend((short)0, (short)5);
    }
}
