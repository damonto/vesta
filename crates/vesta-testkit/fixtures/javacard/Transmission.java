package vesta.demo;
import javacard.framework.*;
public final class Transmission extends Applet implements javacardx.apdu.ExtendedLength {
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
            try {
                apdu.sendBytes((short)0, (short)3);
                reason = 1;
            } catch (APDUException e) {
                short cause = e.getReason();
                byte state = apdu.getCurrentState();
                reason = (short)0x7fff;
                try {
                    apdu.sendBytes((short)0, (short)1);
                } catch (APDUException retry) {
                    if (retry.getReason() == APDUException.ILLEGAL_USE &&
                        ((cause == APDUException.NO_T0_GETRESPONSE && state == APDU.STATE_ERROR_NO_T0_GETRESPONSE) ||
                         (cause == APDUException.NO_T0_REISSUE && state == APDU.STATE_ERROR_NO_T0_REISSUE))) {
                        reason = cause;
                    }
                }
                ISOException.throwIt((short)0x6a80);
            }
        } else {
            Util.setShort(bytes, (short)0, reason);
            apdu.setOutgoingAndSend((short)0, (short)2);
        }
    }
}
