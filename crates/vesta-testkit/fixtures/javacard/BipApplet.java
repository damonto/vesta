package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class BipApplet extends Applet implements ToolkitInterface {
    private byte command, device, qualifier, result, channel, events, lastEvent;

    private short channelStatus, selectedLength, copyEnd;
    private byte receivedByte, requestLocalAddress;

    public static void install(byte[] args, short offset, byte length) {
        new BipApplet().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        registry.setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
        registry.setEvent(ToolkitConstants.EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE);
        registry.setEvent(ToolkitConstants.EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != ToolkitConstants.EVENT_PROFILE_DOWNLOAD) {
            channel = EnvelopeHandlerSystem.getTheHandler().getChannelIdentifier();
            events++;
            lastEvent = (byte)event;
            return;
        }
        if (command == 0) return;
        byte kind = command;
        command = 0;
        ProactiveHandler handler = ProactiveHandlerSystem.getTheHandler();
        if (kind == 0x41 && qualifier == 0 && device >= 0x21 && device <= 0x27) {
            handler.initCloseChannel((byte)(device & 7));
        } else {
            handler.init(kind, qualifier, device);
        }
        if (kind == 0x40) {
            if (qualifier == 4) handler.appendTLV((byte)0xb5, (byte)3);
            handler.appendTLV((byte)0xb9, (short)512);
            if (qualifier == 4) {
                byte[] remote = {0x21, (byte)192, 0, 2, 1};
                if (requestLocalAddress != 0)
                    handler.appendTLV((byte)0xbe, remote, (short)0, (short)0);
                handler.appendTLV((byte)0xbc, (byte)2, (short)8080);
                handler.appendTLV((byte)0xbe, remote, (short)0, (short)5);
            } else {
                handler.appendTLV((byte)0xbc, (byte)3, (short)8080);
            }
        }
        if (kind == 0x42) handler.appendTLV((byte)0xb7, (byte)1);
        if (kind == 0x43) handler.appendTLV((byte)0xb6, (byte)0x5a);
        try {
            result = handler.send();
            if (result >= 0x10) return;
            ProactiveResponseHandler response = ProactiveResponseHandlerSystem.getTheHandler();
            if (kind == 0x40) channel = response.getChannelIdentifier();
            if (kind == 0x42) {
                byte[] data = new byte[2];
                copyEnd = response.copyChannelData(data, (short)1, (short)1);
                receivedByte = data[1];
            }
            if (kind == 0x44) {
                try {
                    channelStatus = response.getChannelStatus(channel);
                } catch (ToolkitException e) {
                    result = (byte)(0x80 | e.getReason());
                }
                selectedLength = response.getValueLength();
            }
        } catch (ToolkitException e) {
            result = (byte)(0x80 | e.getReason());
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x40:
            b[0] = result;
            b[1] = channel;
            b[2] = events;
            b[3] = lastEvent;
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x41:
            command = b[2];
            device = b[3];
            qualifier = 0;
            return;
        case 0x42:
            command = 0x41;
            device = b[3];
            qualifier = 1;
            return;
        case 0x43:
            Util.setShort(b, (short)0, channelStatus);
            Util.setShort(b, (short)2, selectedLength);
            Util.setShort(b, (short)4, copyEnd);
            b[6] = receivedByte;
            apdu.setOutgoingAndSend((short)0, (short)7);
            return;
        case 0x44:
            command = 0x40;
            qualifier = 4;
            device = (byte)0x82;
            requestLocalAddress = b[2];
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
