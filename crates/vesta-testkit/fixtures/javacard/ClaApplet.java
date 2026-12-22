package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacardx.apdu.util.APDUUtil;

public final class ClaApplet extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new ClaApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            // Working storage may overwrite the original command header.
            buffer[0] = buffer[ISO7816.OFFSET_P1];
            buffer[1] = (byte)(apdu.isSecureMessagingCLA() ? 1 : 0);
            buffer[2] = (byte)(apdu.isCommandChainingCLA() ? 1 : 0);
            buffer[3] = (byte)(apdu.isISOInterindustryCLA() ? 1 : 0);
            buffer[4] = (byte)(apdu.isValidCLA() ? 1 : 0);
            buffer[0] = APDU.getCLAChannel();
            apdu.setOutgoingAndSend((short)0, (short)5);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] != 0x40) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        byte cla = buffer[ISO7816.OFFSET_P1];
        buffer[0] = APDUUtil.getCLAChannel(cla);
        buffer[1] = (byte)(APDUUtil.isSecureMessagingCLA(cla) ? 1 : 0);
        buffer[2] = (byte)(APDUUtil.isCommandChainingCLA(cla) ? 1 : 0);
        buffer[3] = (byte)(APDUUtil.isISOInterindustryCLA(cla) ? 1 : 0);
        buffer[4] = (byte)(APDUUtil.isValidCLA(cla) ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)5);
    }
}
