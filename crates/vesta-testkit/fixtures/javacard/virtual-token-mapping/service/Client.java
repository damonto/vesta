package hidden.object;
import javacard.framework.*;
public final class Client extends Applet {
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Worker w = new Worker();
        javacard.framework.service.BasicService base = w;
        byte[] data = apdu.getBuffer();
        boolean result = data[1] == 0x40 ? w.read(apdu) : base.processCommand(apdu);
        data[0] = (byte)(result ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
