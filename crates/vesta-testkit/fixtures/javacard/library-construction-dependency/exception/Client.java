package hidden.client;
import hidden.factory.Factory;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet {
    private Object saved;
    private short caught;

    public static void install(byte[] b, short o, byte n) { new Client().register(b, (short)(o + 1), b[o]); }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == (byte)0x40) {
            saved = Factory.create((short)2);
            try { saved = Factory.create((short)0); }
            catch (ArithmeticException expected) { caught++; }
        }
        Util.setShort(b, (short)0, caught);
        Util.setShort(b, (short)2, Factory.read(saved));
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
