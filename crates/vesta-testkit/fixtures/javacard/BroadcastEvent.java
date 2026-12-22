package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

public final class BroadcastEvent extends Applet implements ToolkitInterface {
    private static final short SMS_CB = 6; // TS 31.130
    private short size;
    private short messageOffset, messageLength;
    private Object storedHandler;
    private byte received, page, first, last, busy;

    public static void install(byte[] b, short off, byte len) {
        new BroadcastEvent().register(b, (short)(off + 1), b[off]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != SMS_CB) return;
        if (busy != 0) ISOException.throwIt((short)0x9300);
        EnvelopeHandler input = EnvelopeHandlerSystem.getTheHandler();
        USATEnvelopeHandler sms = USATEnvelopeHandlerSystem.getTheHandler();
        if (sms == input || sms != USATEnvelopeHandlerSystem.getTheHandler()
                || input.getTag() != (byte)0xd2 || sms.getTag() != input.getTag()
                || input.findTLV((byte)2, (byte)1) == 0) return;
        try {
            storedHandler = sms;
            return;
        } catch (SecurityException expected) {
            // Temporary JCRE entry points cannot be retained by the applet.
        }
        for (byte method = 0; method < 4; method++) {
            try {
                switch (method) {
                    case 0: sms.getTPUDLOffset(); break;
                    case 1: sms.getUserDataLength(); break;
                    case 2: sms.getSecuredDataOffset(); break;
                    default: sms.getSecuredDataLength(); break;
                }
                return;
            } catch (ToolkitException e) {
                if (e.getReason() != ToolkitException.UNAVAILABLE_ELEMENT) return;
            }
        }
        messageOffset = sms.getShortMessageOffset();
        messageLength = sms.getShortMessageLength();
        // Both convenience methods select the page on the USAT handler only.
        if (sms.getValueLength() != (short)(messageOffset + messageLength)
                || input.getValueShort((short)0) != (short)0x8381
                || input.findTLV((byte)0x0c, (byte)1) == 0) return;
        size = input.getValueLength();
        page = input.getValueByte((short)5);
        first = sms.getValueByte(messageOffset);
        last = input.getValueByte((short)(size - 1));
        received++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                ToolkitRegistrySystem.getEntry().setEvent(SMS_CB);
                busy = b[2];
                return;
            case 0x41:
                b[0] = received;
                Util.setShort(b, (short)1, size);
                b[3] = page;
                b[4] = first;
                b[5] = last;
                apdu.setOutgoingAndSend((short)0, (short)6);
                return;
            case 0x42:
                Util.setShort(b, (short)0, messageOffset);
                Util.setShort(b, (short)2, messageLength);
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x43:
                try {
                    USATEnvelopeHandlerSystem.getTheHandler();
                } catch (ToolkitException e) {
                    if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE) return;
                }
                ISOException.throwIt((short)0x6f43);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
