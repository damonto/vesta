package hidden.object;
import hidden.worker.Worker;
import javacard.framework.*;
public final class Client extends Applet {
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Worker w = new Worker();
        Object object = w;
        byte[] data = apdu.getBuffer();
        if (data[1] == 0x40) data[0] = (byte)w.read();
        else data[0] = (byte)(object.equals(w) ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
