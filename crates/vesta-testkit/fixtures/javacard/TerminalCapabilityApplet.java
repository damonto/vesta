package vesta.demo;

import javacard.framework.*;
import uicc.system.*;
import uicc.toolkit.*;

// TS 102 241 v17.0.0 Annexes A and B. Uses the terminal capability outside
// processToolkit as well, independently of the current envelope.
public final class TerminalCapabilityApplet extends Applet implements ToolkitInterface, ServiceConstants {
    private short lastEvent;
    private short calls;
    private byte value;
    private byte previous;
    private byte atInstall;
    private short requested;
    private short reply;
    private BERTLVViewHandler saved;

    public static void install(byte[] args, short offset, byte length) {
        TerminalCapabilityApplet app = new TerminalCapabilityApplet();
        app.register(args, (short)(offset + 1), args[offset]);
        try {
            BERTLVViewHandler view = TerminalCapabilityHandler.getTheHandler();
            if (view.findTLV(TerminalCapabilityHandler.TAG_EUICC_RELATED_CAPABILITIES, (byte)1) != 0)
                app.atInstall = view.getValueByte((short)0);
        } catch (UICCSystemException e) {
            if (e.getReason() != UICCSystemException.TERMINAL_CAPABILITY_NOT_AVAILABLE) throw e;
        }
        ToolkitRegistry r = ToolkitRegistrySystem.getEntry();
        r.setEvent(ToolkitConstants.EVENT_TERMINAL_CAPABILITY);
        r.setEvent(ToolkitConstants.EVENT_TERMINAL_APPLICATIONS);
        r.setEvent(ToolkitConstants.EVENT_EVENT_POLL_INTERVAL_NEGOTIATION);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != ToolkitConstants.EVENT_TERMINAL_APPLICATIONS) {
            try {
                ProactiveHandlerSystem.getTheHandler();
                return;
            } catch (ToolkitException e) {
                if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE) return;
            }
        }
        lastEvent = event;
        calls++;
        if (reply != 0) ISOException.throwIt(reply);
        if (event == ToolkitConstants.EVENT_TERMINAL_CAPABILITY) {
            BERTLVViewHandler h = TerminalCapabilityHandler.getTheHandler();
            previous = value;
            value = h.findTLV(TerminalCapabilityHandler.TAG_EUICC_RELATED_CAPABILITIES, (byte)1) == 0
                ? (byte)0 : h.getValueByte((short)0);
        } else {
            EnvelopeHandler envelope = EnvelopeHandlerSystem.getTheHandler();
            value = envelope.getTag();
            if (event == ToolkitConstants.EVENT_EVENT_POLL_INTERVAL_NEGOTIATION) {
                ToolkitRegistrySystem.getEntry().requestPollInterval(requested);
            }
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
            case 0x40:
                BERTLVViewHandler h = TerminalCapabilityHandler.getTheHandler();
                b[0] = h.getTag();
                Util.setShort(b, (short)1, h.getSize());
                h.copy(b, (short)3, h.getLength());
                apdu.setOutgoingAndSend((short)0, (short)(3 + h.getLength()));
                return;
            case 0x41:
                Util.setShort(b, (short)0, lastEvent);
                Util.setShort(b, (short)2, calls);
                b[4] = value;
                Util.setShort(b, (short)5, ToolkitRegistrySystem.getEntry().getPollInterval());
                apdu.setOutgoingAndSend((short)0, (short)7);
                return;
            case 0x42:
                requested = Util.getShort(b, (short)2);
                return;
            case 0x43:
                UICCSystemException.throwIt((short)7);
                return;
            case 0x44:
                UICCSystemException e = new UICCSystemException((short)8);
                e.setReason((short)(e.getReason() + 1));
                throw e;
            case 0x45:
                BERTLVViewHandler view = TerminalCapabilityHandler.getTheHandler();
                b[0] = view.findTLV(b[2], b[3]);
                if (b[0] != 0) b[1] = view.getValueByte((short)0);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x46:
                try {
                    saved = TerminalCapabilityHandler.getTheHandler();
                } catch (SecurityException expected) {
                    if (saved == null) return;
                }
                ISOException.throwIt((short)0x6f46);
                return;
            case 0x47:
                b[0] = previous;
                b[1] = value;
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x48:
                b[0] = atInstall;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x49:
                // A case 4 command over T=0 pauses at the first send.
                BERTLVViewHandler selected = TerminalCapabilityHandler.getTheHandler();
                b[0] = selected.findTLV(b[2], (byte)1);
                apdu.setOutgoing();
                apdu.setOutgoingLength((short)2);
                apdu.sendBytes((short)0, (short)1);
                b[1] = selected.getValueByte((short)0);
                apdu.sendBytes((short)1, (short)1);
                return;
            case 0x4a:
                reply = Util.getShort(b, (short)2);
                return;
            default:
                ISOException.throwIt((short)0x6d00);
            }
        } catch (UICCSystemException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
