package hidden.client;
import hidden.base.Base;
import hidden.derived.Derived;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet implements javacard.framework.MultiSelectable {
    public boolean select(boolean same) { return !same; }
    public void deselect(boolean same) { }
    private Base saved;
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        Derived sub = new Derived((short)41);
        saved = sub;
        Util.setShort(b, (short)0, (b[1] == (byte)0x40 ? saved.read() : (b[1] == (byte)0x42 ? saved.alternate() : sub.read())));
        apdu.setOutgoingAndSend((short)0,(short)2);
    }
}
