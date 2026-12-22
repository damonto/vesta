package vesta.demo;

import javacard.framework.*;

public class SiblingFirst extends Applet {
    static short shared;
    private byte calls;

    public static void install(byte[] params, short offset, byte length) {
        new SiblingFirst().register(params, (short)(offset + 1), params[offset]);
    }

    static short readShared() { return shared; }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x40) {
            shared = Util.makeShort(buffer[2], buffer[3]);
            calls++;
        }
        buffer[0] = 1;
        buffer[1] = calls;
        Util.setShort(buffer, (short)2, shared);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
