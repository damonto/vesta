package hidden.hierarchy;
import javacard.framework.*;
public abstract class Base extends Applet {
    public short read() { return 9; }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        data[0] = (byte)read();
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
