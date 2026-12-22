package hidden.object;
import javacard.framework.*;
public final class Client extends Applet {
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Worker w = new Worker();
        CardException base = w;
        byte[] data = apdu.getBuffer();
        data[0] = (byte)(data[1] == 0x40 ? w.read() : base.getReason());
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
