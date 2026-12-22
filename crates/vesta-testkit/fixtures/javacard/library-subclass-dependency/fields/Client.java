package hidden.client;
import hidden.base.Base;
import hidden.derived.Derived;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet {
    private Derived saved;
    public static void install(byte[] b, short o, byte n) { new Client().register(b, (short)(o + 1), b[o]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == (byte)0x40) saved = new Derived((short)0x1234, (byte)7);
        Base ref = saved;
        Util.setShort(b, (short)0, ref.read());
        b[2] = saved.lower;
        Util.setShort(b, (short)3, saved.inherited());
        apdu.setOutgoingAndSend((short)0,(short)5);
    }
}
