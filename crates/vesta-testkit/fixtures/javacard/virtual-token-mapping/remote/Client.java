package hidden.remote;
import javacard.framework.*;
public final class Client extends Applet implements Reading {
    public short read() { return 41; }
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        data[0] = (byte)read();
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
