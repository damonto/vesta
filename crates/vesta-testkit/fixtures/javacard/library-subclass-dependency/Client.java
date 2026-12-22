package hidden.client;
import hidden.base.Base;
import hidden.derived.Derived;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet {
    private Base saved;
    public static void install(byte[] b, short o, byte n) { new Client().register(b, (short)(o + 1), b[o]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == (byte)0x40) saved = new Derived((short)41);
        Util.setShort(b, (short)0, saved.read());
        apdu.setOutgoingAndSend((short)0,(short)2);
    }
}
