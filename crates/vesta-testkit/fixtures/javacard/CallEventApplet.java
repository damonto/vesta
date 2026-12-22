package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class CallEventApplet extends Applet implements ToolkitInterface {
    private static final short MO_SMS_CONTROL = 10;
    private byte mode, calls, smsMode;

    public static void install(byte[] args, short offset, byte length) {
        new CallEventApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return client == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == MO_SMS_CONTROL) {
            if (EnvelopeHandlerSystem.getTheHandler().getTag() != (byte)0xd5) return;
            if (smsMode == 3) ISOException.throwIt((short)0x9300);
            EnvelopeResponseHandler reply = EnvelopeResponseHandlerSystem.getTheHandler();
            if (smsMode == 2 || smsMode == 4) {
                reply.appendTLV((byte)0x86, (short)0x9121);
                if (smsMode == 2) reply.appendTLV((byte)0x86, (short)0x9143);
                reply.postAsBERTLV(false, (byte)2);
            } else {
                reply.postAsBERTLV(false, (byte)1);
            }
            return;
        }
        if (event != ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA) return;
        EnvelopeHandler input = EnvelopeHandlerSystem.getTheHandler();
        if (input.getTag() != ToolkitConstants.BTAG_CALL_CONTROL) return;
        calls++;
        if (mode == 0) return;
        if (mode == 3) ISOException.throwIt((short)0x9300);
        EnvelopeResponseHandler response = EnvelopeResponseHandlerSystem.getTheHandler();
        if (mode == 2) response.appendTLV((byte)0x86, (short)0x9143);
        if (mode == 4) {
            byte[] destination = {'t', 'e', 'l', ':', '+', '3', '4'};
            response.appendTLV((byte)0xb1, destination, (short)0, (short)destination.length);
        }
        response.postAsBERTLV(false, mode == 4 ? (byte)2 : mode);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        try {
            switch (b[1]) {
                case 0x40:
                    registry.setEvent(ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA);
                    mode = b[2];
                    return;
                case 0x41:
                    registry.clearEvent(ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA);
                    return;
                case 0x42:
                    short[] events = {ToolkitConstants.EVENT_PROFILE_DOWNLOAD,
                                      ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA};
                    registry.setEventList(events, (short)0, (short)2);
                    return;
                case 0x43:
                    b[0] = calls;
                    b[1] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA) ? 1 : 0);
                    b[2] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_PROFILE_DOWNLOAD) ? 1 : 0);
                    apdu.setOutgoingAndSend((short)0, (short)3);
                    return;
                case 0x44:
                    JCSystem.beginTransaction();
                    registry.clearEvent(ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA);
                    JCSystem.abortTransaction();
                    return;
                case 0x45:
                    registry.setEvent(MO_SMS_CONTROL);
                    smsMode = b[2];
                    return;
                case 0x46:
                    registry.clearEvent(MO_SMS_CONTROL);
                    return;
                case 0x47:
                    short[] controls = {ToolkitConstants.EVENT_CALL_CONTROL_BY_NAA, MO_SMS_CONTROL};
                    registry.setEventList(controls, (short)0, (short)2);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
