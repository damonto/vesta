package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.toolkit.ToolkitConstants;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

public final class FormattedUssd extends Applet implements ToolkitInterface {
    private short calls, offset, length;
    private byte first, last, sequence;
    private boolean busy;

    public static void install(byte[] b, short off, byte len) {
        new FormattedUssd().register(b, (short)(off + 1), b[off]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != ToolkitConstants.EVENT_FORMATTED_USSD) return;
        if (busy) ISOException.throwIt((short)0x9300);
        USATEnvelopeHandler h = USATEnvelopeHandlerSystem.getTheHandler();
        offset = h.getSecuredDataOffset();
        length = h.getSecuredDataLength();
        first = length == 0 ? 0 : h.getValueByte(offset);
        last = length == 0 ? 0 : h.getValueByte((short)(offset + length - 1));
        sequence = (h.getValueByte((short)1) & 4) == 0 ? 0 : h.getValueByte((short)4);
        calls++;
        EnvelopeResponseHandler reply = EnvelopeResponseHandlerSystem.getTheHandler();
        reply.appendTLV((byte)5, last);
        reply.post(last != 0);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x40:
            try {
                ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_FORMATTED_USSD);
            } catch (ToolkitException e) {
                ISOException.throwIt((short)(0x6f00 | e.getReason()));
            }
            busy = b[2] != 0;
            return;
        case 0x41:
            Util.setShort(b, (short)0, calls);
            Util.setShort(b, (short)2, offset);
            Util.setShort(b, (short)4, length);
            b[6] = first;
            b[7] = last;
            b[8] = sequence;
            apdu.setOutgoingAndSend((short)0, (short)9);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
