package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
public final class Client extends Applet {
    private short calls;
    private static Client[] other;
    public static void install(byte[] b, short off, byte len) { new Client().register(b, (short)(off + 1), b[off]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        calls++;
        if (b[ISO7816.OFFSET_INS] == 0x40) {
            other = new Client[1];
            Arithmetic.state = new Arithmetic[b[ISO7816.OFFSET_P1]];
            Arithmetic.state[0] = new Arithmetic();
        }
        Util.setShort(b, (short)0, Arithmetic.count());
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
