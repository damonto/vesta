package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class EnvelopeApplet extends Applet implements ToolkitInterface {
    private byte mode;
    private byte count;
    private byte state;
    private byte tag;
    private Object saved;

    public static void install(byte[] args, short offset, byte length) {
        new EnvelopeApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != ToolkitConstants.EVENT_UNRECOGNIZED_ENVELOPE) return;
        count++;
        EnvelopeHandler input = EnvelopeHandlerSystem.getTheHandler();
        tag = input.getTag();
        input.findTLV((byte)2, (byte)1);
        short devices = input.getValueShort((short)0);
        state = 0;
        try {
            EnvelopeResponseHandler response = EnvelopeResponseHandlerSystem.getTheHandler();
            if (response.getLength() != 0) return;
            if (mode == 3) {
                postIdentifiers(input, response);
                return;
            }
            response.appendTLV((byte)0x82, devices);
            state = 1;
            if (mode == 0) return;
            try {
                saved = response;
                return;
            } catch (SecurityException expected) {
                state = 2;
            }
            if (mode == 1) response.post(true);
            else response.postAsBERTLV(false, (byte)0xe2);
            state = 3;
            response.getLength();
            state = 4;
        } catch (ToolkitException e) {
            if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE)
                state += 0x10;
        }
    }

    private static void postIdentifiers(EnvelopeHandler input, EnvelopeResponseHandler response) {
        // Report each convenience getter together with the value under its cursor.
        try {
            byte item = input.getItemIdentifier();
            response.appendTLV((byte)0x10, item, input.getValueByte((short)0));
        } catch (ToolkitException e) {
            response.appendTLV((byte)0x10, (byte)e.getReason());
        }
        try {
            byte id = input.getChannelIdentifier();
            response.appendTLV((byte)0x38, id, input.getValueByte((short)0));
        } catch (ToolkitException e) {
            response.appendTLV((byte)0x38, (byte)e.getReason());
        }
        try {
            short status = input.getChannelStatus((byte)5);
            response.appendTLV((byte)0x38, status, input.getValueShort((short)0));
        } catch (ToolkitException e) {
            response.appendTLV((byte)0x38, (byte)e.getReason());
        }
        response.post(true);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_UNRECOGNIZED_ENVELOPE);
                mode = b[2];
                return;
            case 0x41:
                b[0] = count;
                b[1] = state;
                b[2] = tag;
                apdu.setOutgoingAndSend((short)0, (short)3);
                return;
            case 0x42:
                try {
                    EnvelopeResponseHandlerSystem.getTheHandler();
                } catch (ToolkitException e) {
                    if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE) return;
                }
                ISOException.throwIt((short)0x6f42);
                return;
            default:
                ISOException.throwIt((short)0x6d00);
        }
    }
}
