package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
public final class Client extends Applet {
    private short calls;
    public static void install(byte[] b, short off, byte len) { new Client().register(b, (short)(off + 1), b[off]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        calls++;
        if (b[ISO7816.OFFSET_INS] == 0x40) {
            Arithmetic.state = JCSystem.makeTransientByteArray((short)2, b[ISO7816.OFFSET_P1]);
            Arithmetic.state[0] = b[ISO7816.OFFSET_P2];
        } else if (b[ISO7816.OFFSET_INS] == 0x42) {
            JCSystem.beginTransaction();
            Arithmetic.state[0] = b[ISO7816.OFFSET_P2];
            JCSystem.abortTransaction();
        }
        b[0] = JCSystem.isTransient(Arithmetic.state);
        b[1] = Arithmetic.state[0];
        apdu.setOutgoingAndSend((short)0,(short)2);
    }
}
