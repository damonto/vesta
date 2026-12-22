package vesta.demo;

import javacard.framework.*;
import sim.toolkit.*;

public final class SimSmsDownload extends Applet implements ToolkitInterface {
    public static void install(byte[] data, short offset, byte length) {
        new SimSmsDownload().register(data, (short)(offset + 1), data[offset]);
        ToolkitRegistry.getEntry().setEvent(ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_ENV);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(byte event) {
        if (event != ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_ENV) return;
        EnvelopeHandler sms = EnvelopeHandler.getTheHandler();
        if (sms.findTLV((byte)0x0b, (byte)1) == 0) return;
        byte value = sms.getValueByte((short)(sms.getValueLength() - 1));
        EnvelopeResponseHandler response = EnvelopeResponseHandler.getTheHandler();
        response.appendTLV((byte)0x05, value);
        response.post(value == 0 ? ToolkitConstants.SW1_RP_ERROR : ToolkitConstants.SW1_RP_ACK);
    }

    public void process(APDU apdu) {
        if (!selectingApplet()) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
}
