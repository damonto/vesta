package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.access.fileadministration.*;

public final class ActivityEvents extends Applet implements ToolkitInterface {
    private short history;
    private short source;
    private short detail;
    private Object saved;

    public static void install(byte[] args, short offset, byte length) {
        new ActivityEvents().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        if (caller == null && parameter == 1) return this;
        return null;
    }

    public void processToolkit(short event) {
        EnvelopeHandler handler = EnvelopeHandlerSystem.getTheHandler();
        if (event == ToolkitConstants.EVENT_APPLICATION_DESELECT) {
            if (handler.getTag() != (byte)0xd8 || handler.findTLV(ToolkitConstants.TAG_AID, (byte)1) == 0)
                ISOException.throwIt((short)0x6f29);
            short length = handler.getValueLength();
            detail = handler.getValueShort((short)(length - 2));
            source = length;
            history = (short)((history << 8) | event);
            return;
        }
        if (handler.getTag() != (byte)0xd6 || handler.findTLV((byte)0x19, (byte)1) == 0)
            ISOException.throwIt((short)0x6f20);
        byte code = handler.getValueByte((short)0);
        switch (event) {
            case 37: // TS 31.130 data connection status change
                handler.findTLV((byte)0x1d, (byte)1);
                detail = (short)(handler.getValueByte((short)0) << 8);
                handler.findTLV((byte)0x2a, (byte)1);
                detail |= handler.getValueByte((short)0);
                break;
            case 118: // TS 31.130 CAG cell selection
            case 33: // TS 31.130 CSG cell selection
                handler.findTLV((byte)0x55, (byte)1);
                detail = handler.getValueShort((short)0);
                break;
            case 31: // TS 31.130 network rejection
                handler.findTLV((byte)0x74, (byte)1);
                detail = (short)(handler.getValueByte((short)0) << 8);
                handler.findTLV((byte)0x75, (byte)1);
                detail |= (short)(handler.getValueByte((short)0) & 255);
                break;
            case 119: // TS 31.130 IMS registration
                if (handler.findTLV((byte)0x77, (byte)1) != 0) {
                    detail = handler.getValueLength();
                } else {
                    handler.findTLV((byte)0x78, (byte)1);
                    detail = handler.getValueShort((short)1);
                }
                break;
            case 120: // TS 31.130 incoming IMS data
                handler.findTLV((byte)0x76, (byte)1);
                detail = handler.getValueLength();
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED:
                handler.findTLV((byte)0x67, (byte)1);
                detail = (short)((handler.getValueByte((short)0) << 8) | handler.getValueLength());
                break;
            case 30: // TS 31.130 EVENT_EVENT_DOWNLOAD_IWLAN_ACCESS_STATUS
                handler.findTLV((byte)0x4b, (byte)1);
                detail = handler.getValueByte((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_CONTACTLESS_STATE_REQUEST:
                handler.findTLV(ToolkitConstants.TAG_CONTACTLESS_STATE_REQUEST, (byte)1);
                detail = handler.getValueByte((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_HCI_CONNECTIVITY:
                detail = handler.getLength();
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_LOCATION_STATUS:
                handler.findTLV(ToolkitConstants.TAG_LOCATION_STATUS, (byte)1);
                detail = handler.getValueByte((short)0);
                if (detail == 0) {
                    handler.findTLV(ToolkitConstants.TAG_LOCATION_INFORMATION, (byte)1);
                    detail = handler.getValueLength();
                }
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_MT_CALL:
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_CALL_CONNECTED:
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_CALL_DISCONNECTED:
                if (handler.findTLV((byte)0x55, (byte)1) != 0) {
                    detail = handler.getValueShort((short)1);
                } else if (handler.findTLV((byte)0x31, (byte)1) != 0) {
                    detail = handler.getValueLength();
                } else if (handler.findTLV((byte)0x7e, (byte)1) != 0) {
                    detail = handler.getValueByte((short)0);
                } else {
                    handler.findTLV((byte)0x1c, (byte)1);
                    detail = handler.getValueLength();
                }
                break;
            case ToolkitConstants.EVENT_EVENT_BROWSING_STATUS:
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE:
                byte variableTag = event == ToolkitConstants.EVENT_EVENT_BROWSING_STATUS
                        ? ToolkitConstants.TAG_BROWSING_STATUS : ToolkitConstants.TAG_ACCESS_TECHNOLOGY;
                handler.findTLV(variableTag, (byte)1);
                detail = handler.getValueShort((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_CARD_READER_STATUS:
                handler.findTLV(ToolkitConstants.TAG_CARD_READER_STATUS, (byte)1);
                detail = (short)(handler.getValueByte((short)0) & 255);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_DISPLAY_PARAMETER_CHANGED:
                handler.findTLV(ToolkitConstants.TAG_DISPLAY_PARAMETERS, (byte)1);
                detail = handler.getValueShort((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_NETWORK_SEARCH_MODE_CHANGE:
                handler.findTLV(ToolkitConstants.TAG_NETWORK_SEARCH_MODE, (byte)1);
                detail = handler.getValueByte((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_LANGUAGE_SELECTION:
                if (code != 7) ISOException.throwIt((short)0x6f23);
                handler.findTLV((byte)0x2d, (byte)1);
                detail = handler.getValueShort((short)0);
                break;
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_BROWSER_TERMINATION:
            case ToolkitConstants.EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE:
                byte tag = (byte)(event == ToolkitConstants.EVENT_EVENT_DOWNLOAD_BROWSER_TERMINATION ? 0x34 : 0x3f);
                handler.findTLV(tag, (byte)1);
                detail = handler.getValueByte((short)0);
                break;
            default:
                if (code != (short)(event - 12)) ISOException.throwIt((short)0x6f24);
        }
        handler.findTLV((byte)2, (byte)1);
        source = handler.getValueShort((short)0);
        try {
            saved = handler;
            ISOException.throwIt((short)0x6f21);
        } catch (SecurityException expected) {
            // The runtime owns the temporary entry point.
        }
        if (event == ToolkitConstants.EVENT_EVENT_DOWNLOAD_MT_CALL) {
            AdminFileView admin = AdminFileViewBuilder.getTheUICCAdminFileView((byte)0);
            try {
                admin.createFile(handler);
                ISOException.throwIt((short)0x6f25);
            } catch (AdminException e) {
                if (e.getReason() != 1) ISOException.throwIt((short)0x6f26);
            }
            try {
                admin.resizeFile(handler);
                ISOException.throwIt((short)0x6f27);
            } catch (AdminException e) {
                if (e.getReason() != 1) ISOException.throwIt((short)0x6f28);
            }
        }
        history = (short)((history << 8) | event);
        if (event == ToolkitConstants.EVENT_EVENT_DOWNLOAD_IDLE_SCREEN_AVAILABLE)
            ToolkitRegistrySystem.getEntry().clearEvent(event);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        switch (buffer[1]) {
            case 0x40:
                Util.setShort(buffer, (short)0, history);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x43:
                Util.setShort(buffer, (short)0, source);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x44:
                try {
                    EnvelopeHandlerSystem.getTheHandler();
                    ISOException.throwIt((short)0x6f22);
                } catch (ToolkitException e) {
                    ISOException.throwIt((short)(0x6f00 | e.getReason()));
                }
                return;
            case 0x45:
                Util.setShort(buffer, (short)0, detail);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x46:
                short[] events = {ToolkitConstants.EVENT_EVENT_DOWNLOAD_HCI_CONNECTIVITY,
                        ToolkitConstants.EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED};
                registry.setEventList(events, (short)0, (short)2);
                return;
            case 0x47:
                JCSystem.beginTransaction();
                registry.clearEvent(ToolkitConstants.EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED);
                JCSystem.abortTransaction();
                return;
            case 0x41:
                registry.setEvent((short)(buffer[2] & 255));
                return;
            case 0x42:
                registry.clearEvent((short)(buffer[2] & 255));
                return;
            default:
                ISOException.throwIt((short)0x6d00);
        }
    }
}
