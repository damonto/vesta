package vesta.counterclient;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import vesta.relay.Relay;
public final class CounterClient extends Applet {
    public static void install(byte[] params, short off, byte len) { new CounterClient().register(params, (short)(off + 1), params[off]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        short value;
        if (buffer[1] == 0x40) {
            JCSystem.beginTransaction();
            Relay.read((short)7);
            JCSystem.abortTransaction();
            value = Relay.read((short)2);
        } else {
            value = Relay.read((short)0);
        }
        Util.setShort(buffer, (short)0, value);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
