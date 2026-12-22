package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
class Counter { short value; Counter(short value) { this.value = value; } }
public final class Client extends Applet {
    private short calls;
    public static void install(byte[] b, short o, byte n) { new Client().register(b,(short)(o+1),b[o]); }
    public void process(APDU a) {
        if (selectingApplet()) return;
        calls++;
        byte[] b = a.getBuffer();
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40: Arithmetic.state = new Counter((short)b[ISO7816.OFFSET_P1]); break;
        case 0x42:
            JCSystem.beginTransaction(); Arithmetic.state = null; JCSystem.abortTransaction(); break;
        }
        short result = ((Counter)Arithmetic.state).value;
        Util.setShort(b, (short)0, result);
        a.setOutgoingAndSend((short)0,(short)2);
    }
}
