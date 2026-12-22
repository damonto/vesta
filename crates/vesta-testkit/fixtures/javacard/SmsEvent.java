package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.toolkit.ToolkitConstants;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

public final class SmsEvent extends Applet implements ToolkitInterface {
    private short udl, userLength, offset, length;
    private byte first, last, received, busy;
    private short recordStatus, serviceCentre, aidSuffix;
    private byte updates;

    public static void install(byte[] args, short off, byte len) {
        new SmsEvent().register(args, (short)(off + 1), args[off]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_UNFORMATTED_USSD) {
            if (busy != 0) ISOException.throwIt((short)0x9300);
            USATEnvelopeHandler ussd = USATEnvelopeHandlerSystem.getTheHandler();
            if (ussd.getTag() != (byte)0xd9 || ussd.findTLV((byte)0x0a, (byte)1) == 0) return;
            short last = (short)(ussd.getValueLength() - 1);
            EnvelopeResponseHandler reply = EnvelopeResponseHandlerSystem.getTheHandler();
            reply.appendTLV((byte)0x05, ussd.getValueByte(last));
            reply.post(ussd.getValueByte(last) != 0);
            return;
        }
        if (event != ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_ENV
                && event != ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_UPD) return;
        USATEnvelopeHandler sms = USATEnvelopeHandlerSystem.getTheHandler();
        if (sms.getTag() != ToolkitConstants.BTAG_SMS_PP_DOWNLOAD) return;
        if (event == ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_UPD) {
            if (sms.findTLV((byte)2, (byte)1) == 0) return;
            recordStatus = sms.getValueShort((short)0);
            if (sms.findTLV((byte)6, (byte)1) == 0) return;
            serviceCentre = sms.getValueShort((short)0);
            aidSuffix = 0;
            if (sms.findTLV((byte)0x2f, (byte)1) != 0) {
                aidSuffix = sms.getValueShort((short)(sms.getValueLength() - 2));
            }
            try {
                EnvelopeResponseHandlerSystem.getTheHandler();
                return;
            } catch (ToolkitException e) {
                if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE) return;
            }
        } else if (busy != 0) {
            ISOException.throwIt((short)0x9300);
        }
        udl = sms.getTPUDLOffset();
        userLength = sms.getUserDataLength();
        offset = sms.getShortMessageOffset();
        length = sms.getShortMessageLength();
        if (length == 0) {
            first = 0;
            last = 0;
        } else {
            first = sms.getValueByte(offset);
            last = sms.getValueByte((short)(offset + length - 1));
        }
        if (event == ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_UPD) {
            updates++;
            return;
        }
        received++;
        EnvelopeResponseHandler response = EnvelopeResponseHandlerSystem.getTheHandler();
        response.appendTLV((byte)0x05, received);
        response.post(true);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[1]) {
            case 0x44:
                ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_UNFORMATTED_USSD);
                return;
            case 0x40:
                ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_ENV);
                busy = buffer[2];
                return;
            case 0x41:
                Util.setShort(buffer, (short)0, udl);
                Util.setShort(buffer, (short)2, userLength);
                Util.setShort(buffer, (short)4, offset);
                Util.setShort(buffer, (short)6, length);
                buffer[8] = first;
                buffer[9] = last;
                buffer[10] = received;
                apdu.setOutgoingAndSend((short)0, (short)11);
                return;
            case 0x42:
                ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_UNFORMATTED_SMS_PP_UPD);
                return;
            case 0x43:
                Util.setShort(buffer, (short)0, recordStatus);
                Util.setShort(buffer, (short)2, serviceCentre);
                Util.setShort(buffer, (short)4, aidSuffix);
                buffer[6] = updates;
                apdu.setOutgoingAndSend((short)0, (short)7);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
