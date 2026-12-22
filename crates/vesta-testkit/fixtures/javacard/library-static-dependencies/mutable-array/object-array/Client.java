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
            Arithmetic.state = new Object[1];
            short[] element = new short[1];
            element[0] = (short)b[ISO7816.OFFSET_P1];
            Arithmetic.state[0] = element;
        }
        short result = ((short[])Arithmetic.state[0])[0];
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
