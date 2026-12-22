package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class AvailableApplet extends Applet implements ToolkitInterface {
    private static byte sequence;
    private byte repeats, calls, first, last;
    private boolean armed, send, observedPeer;

    public static void install(byte[] args, short offset, byte length) {
        new AvailableApplet().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD) {
            if (armed) {
                armed = false;
                registry.setEvent(ToolkitConstants.EVENT_PROACTIVE_HANDLER_AVAILABLE);
            }
            return;
        }
        if (registry.isEventSet(event)) return;
        observedPeer = ToolkitRegistrySystem.isPrioritizedProactiveHandlerAvailableEventSet();
        if (++calls == 1) first = (byte)(sequence + 1);
        last = ++sequence;
        if (repeats != 0) {
            repeats--;
            registry.setEvent(event);
        }
        if (send) {
            send = false;
            ProactiveHandler handler = ProactiveHandlerSystem.getTheHandler();
            handler.initMoreTime();
            handler.send();
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                b[0] = calls;
                b[1] = first;
                b[2] = last;
                b[3] = (byte)(ToolkitRegistrySystem.getEntry().isEventSet(
                        ToolkitConstants.EVENT_PROACTIVE_HANDLER_AVAILABLE) ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x41:
                repeats = b[2];
                send = b[3] != 0;
                armed = true;
                return;
            case 0x42:
                b[0] = (byte)(ToolkitRegistrySystem.isPrioritizedProactiveHandlerAvailableEventSet() ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x43:
                ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
                if (b[2] == 0) registry.clearEvent(ToolkitConstants.EVENT_PROACTIVE_HANDLER_AVAILABLE);
                else registry.setEvent(ToolkitConstants.EVENT_PROACTIVE_HANDLER_AVAILABLE);
                return;
            case 0x44:
                b[0] = (byte)(observedPeer ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
