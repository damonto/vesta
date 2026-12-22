package vesta.demo;

import javacard.framework.*;
import sim.toolkit.*;

public final class SimEnvelopeApplet extends Applet implements ToolkitInterface {
    private byte count;

    public static void install(byte[] buffer, short offset, byte length) {
        new SimEnvelopeApplet().register(buffer, (short)(offset + 1), buffer[offset]);
        ToolkitRegistry.getEntry().setEvent(ToolkitConstants.EVENT_UNRECOGNIZED_ENVELOPE);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(byte event) {
        if (event != ToolkitConstants.EVENT_UNRECOGNIZED_ENVELOPE) return;
        EnvelopeHandler envelope = EnvelopeHandler.getTheHandler();
        if (envelope.findTLV((byte) 2, (byte) 1) == 0) return;
        byte source = envelope.getValueByte((short) 0);
        byte target = envelope.getValueByte((short) 1);
        EnvelopeResponseHandler response = EnvelopeResponseHandler.getTheHandler();
        response.appendTLV((byte) 0x82, source, target);
        count++;
        byte tag = envelope.getEnvelopeTag();
        if (tag == (byte) 0xe1)
            response.postAsBERTLV(ToolkitConstants.SW1_RP_ACK, tag);
        else
            response.post(ToolkitConstants.SW1_RP_ERROR);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        apdu.getBuffer()[0] = count;
        apdu.setOutgoingAndSend((short) 0, (short) 1);
    }
}
