package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
public final class Client extends Applet {
    public static void install(byte[] b, short off, byte len) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short cmd = b[ISO7816.OFFSET_P1];
        short arg = b[ISO7816.OFFSET_P2];
        short value;
        try {
            if (cmd == 5 || cmd == 6) {
                JCSystem.beginTransaction();
                Arithmetic.invoke((short)(cmd == 5 ? 0 : 3), arg);
                JCSystem.abortTransaction();
                value = Arithmetic.invoke((short)4, arg);
            } else {
                value = Arithmetic.invoke(cmd, arg);
            }
        } catch (SecurityException denied) { value = -1; }
        Util.setShort(b, (short)0, value);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
