package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
public final class Client extends Applet {
    private Object alias;
    public static void install(byte[] b, short o, byte n) { new Client().register(b,(short)(o+1),b[o]); }
    public void process(APDU a) {
        if (selectingApplet()) return;
        byte[] b = a.getBuffer();
        if (b[1] == 0x40) { alias = new Object(); Arithmetic.state = alias; }
        else if (b[1] == 0x42) { JCSystem.beginTransaction(); Arithmetic.state = null; JCSystem.abortTransaction(); }
        else if (b[1] == 0x43) { alias = Arithmetic.state; }
        b[0] = (byte)(alias != null && alias == Arithmetic.state ? 1 : 0);
        a.setOutgoingAndSend((short)0,(short)1);
    }
}
