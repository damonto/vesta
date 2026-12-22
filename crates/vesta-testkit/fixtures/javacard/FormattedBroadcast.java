package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

public final class FormattedBroadcast extends Applet implements ToolkitInterface {
    private static final short EVENT = 24;
    private short calls, length, offset, record;
    private byte first, last;
    private byte behavior;

    public static void install(byte[] b, short off, byte len) {
        new FormattedBroadcast().register(b, (short)(off + 1), b[off]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != EVENT && event != 2 && event != 3) return;
        if (behavior == 1) ISOException.throwIt((short)0x9300);
        if (behavior == 2) ISOException.throwIt((short)0x6f34);
        if (behavior == 3) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
        USATEnvelopeHandler handler = USATEnvelopeHandlerSystem.getTheHandler();
        offset = handler.getSecuredDataOffset();
        length = handler.getSecuredDataLength();
        first = length == 0 ? 0 : handler.getValueByte(offset);
        last = length == 0 ? 0 : handler.getValueByte((short)(offset + length - 1));
        calls++;
        if (event == 3 && handler.findTLV((byte)2, (byte)1) != 0) {
            record = handler.getValueShort((short)0);
        }
        if (event == 2) {
            EnvelopeResponseHandler reply = EnvelopeResponseHandlerSystem.getTheHandler();
            reply.appendTLV((byte)5, last);
            reply.post(last != 0);
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x42:
            try {
                ToolkitRegistrySystem.getEntry().setEvent((short)2);
                ToolkitRegistrySystem.getEntry().setEvent((short)3);
            } catch (ToolkitException e) {
                ISOException.throwIt((short)(0x6f00 | e.getReason()));
            }
            behavior = b[2];
            return;
        case 0x43:
            Util.setShort(b, (short)0, record);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        case 0x40:
            try {
                ToolkitRegistrySystem.getEntry().setEvent(EVENT);
            } catch (ToolkitException e) {
                ISOException.throwIt((short)(0x6f00 | e.getReason()));
            }
            behavior = b[2];
            return;
        case 0x41:
            Util.setShort(b, (short)0, calls);
            Util.setShort(b, (short)2, offset);
            Util.setShort(b, (short)4, length);
            b[6] = first;
            b[7] = last;
            apdu.setOutgoingAndSend((short)0, (short)8);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
