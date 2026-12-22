package hidden.client;
import hidden.factory.Factory;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet {
    private Object saved;

    public static void install(byte[] data, short off, byte len) {
        new Client().register(data, (short)(off + 1), data[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        if (buf[1] == (byte)0x40) saved = Factory.create((short)0x1234);
        Util.setShort(buf, (short)0, Factory.read(saved));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
