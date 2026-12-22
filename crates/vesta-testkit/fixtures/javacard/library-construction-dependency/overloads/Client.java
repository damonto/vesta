package hidden.client;
import hidden.factory.Factory;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class Client extends Applet {
    private Object plain;
    private Object parameterized;

    public static void install(byte[] data, short off, byte len) {
        new Client().register(data, (short)(off + 1), data[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == (byte)0x40) {
            plain = Factory.create((short)0);
            parameterized = Factory.create((short)1);
        }
        Util.setShort(buffer, (short)0, Factory.read(plain));
        Util.setShort(buffer, (short)2, Factory.read(parameterized));
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
