package vesta.demo;
import javacard.framework.*;
public final class Transmission extends Applet {
    private short reason;
    public static void install(byte[] data, short off, byte len) {
        new Transmission().register(data, (short)(off + 1), data[off]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] bytes = apdu.getBuffer();
        if (bytes[1] == 0x40) {
            reason = 0;
            apdu.setOutgoingNoChaining();
            apdu.setOutgoingLength((short)3);
            JCSystem.beginTransaction();
            reason = 2;
            try {
                apdu.sendBytes((short)0, (short)3);
                JCSystem.commitTransaction();
                reason = 1;
            } catch (APDUException e) {
                JCSystem.abortTransaction();
                reason = e.getReason();
            }
        } else {
            Util.setShort(bytes, (short)0, reason);
            apdu.setOutgoingAndSend((short)0, (short)2);
        }
    }
}
