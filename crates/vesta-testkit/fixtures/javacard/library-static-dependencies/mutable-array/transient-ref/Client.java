package vesta.client;

import javacard.framework.*;
import vesta.arithmetic.Arithmetic;

public final class Client extends Applet {
    private byte[] marker = { 37 };
    private short calls;
    public static void install(byte[] args, short off, byte len) {
        new Client().register(args, (short)(off + 1), args[off]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        calls++;
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                Object[] state = JCSystem.makeTransientObjectArray((short)1, buffer[ISO7816.OFFSET_P1]);
                state[0] = marker;
                Arithmetic.state = state;
                break;
            case 0x42:
                JCSystem.beginTransaction();
                Arithmetic.state[0] = marker;
                JCSystem.abortTransaction();
                break;
            case 0x43:
                JCSystem.beginTransaction();
                Arithmetic.state[0] = new byte[1];
                JCSystem.abortTransaction();
                break;
        }
        Object element = Arithmetic.state[0];
        buffer[0] = JCSystem.isTransient(Arithmetic.state);
        buffer[1] = element == null ? (byte)-1 : ((byte[])element)[0];
        buffer[2] = (byte)(element == marker ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}
