package vesta.client;
import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
public final class Client extends Applet {
    private vesta.arithmetic.Reading alias;
    public static void install(byte[] b, short o, byte n) { new Client().register(b,(short)(o+1),b[o]); }
    public void process(APDU a) {
        if (selectingApplet()) return;
        byte[] b = a.getBuffer();
        if (b[1] == 0x40) { alias = new Arithmetic((short)b[2]); Arithmetic.state = alias; }
        else { alias = Arithmetic.state; }
        Util.setShort(b,(short)0, alias.read());
        a.setOutgoingAndSend((short)0,(short)2);
    }
}
