package vesta.demo;

import javacard.framework.*;

public final class StrippedLocalReferences extends Applet {
    private Object saved;
    private Object alias;
    private short writes;

    public static void install(byte[] parameters, short offset, byte length) {
        new StrippedLocalReferences().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            byte[] value = new byte[1];
            value[0] = buffer[ISO7816.OFFSET_P1];
            saved = value;
            alias = saved;
            writes++;
        } else if (buffer[ISO7816.OFFSET_INS] == 0x42) {
            JCSystem.beginTransaction();
            saved = null;
            alias = this;
            JCSystem.abortTransaction();
        }
        buffer[0] = (byte)(saved == alias ? 1 : 0);
        buffer[1] = saved == null ? (byte)0 : ((byte[])saved)[0];
        Util.setShort(buffer, (short)2, writes);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
