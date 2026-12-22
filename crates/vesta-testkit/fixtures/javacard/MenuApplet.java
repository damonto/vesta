package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class MenuApplet extends Applet implements ToolkitInterface {
    private static byte installed;
    private byte item, calls, lastEvent, lastItem;

    public static void install(byte[] args, short offset, byte length) {
        MenuApplet app = new MenuApplet();
        app.register(args, (short)(offset + 1), args[offset]);
        boolean first = ++installed == 1;
        byte[] text = {(byte)(first ? 'A' : 'B')};
        app.item = ToolkitRegistrySystem.getEntry().initMenuEntry(text, (short)0, (short)1,
                (byte)0, first, (byte)0, (short)0);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        EnvelopeHandler input = EnvelopeHandlerSystem.getTheHandler();
        if (input.getTag() != (byte)0xd3) return;
        lastItem = input.getItemIdentifier();
        lastEvent = (byte)event;
        calls++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        try {
            switch (b[1]) {
                case 0x40:
                    b[0] = item;
                    b[1] = calls;
                    b[2] = lastEvent;
                    b[3] = lastItem;
                    apdu.setOutgoingAndSend((short)0, (short)4);
                    return;
                case 0x41:
                    registry.disableMenuEntry(item);
                    return;
                case 0x42:
                    registry.enableMenuEntry(item);
                    return;
                case 0x43:
                    JCSystem.beginTransaction();
                    registry.disableMenuEntry(item);
                    JCSystem.abortTransaction();
                    return;
                case 0x44:
                    registry.changeMenuEntry(item, b, (short)2, (short)1, (byte)0, true,
                            (byte)0, (short)0);
                    return;
                case 0x45:
                    registry.disableMenuEntry(b[2]);
                    return;
                case 0x46:
                    byte[] caption = {(byte)'I'};
                    registry.changeMenuEntry(item, caption, (short)0, (short)1, (byte)0x21, true,
                            b[3], (short)(b[2] & 255));
                    return;
                case 0x47:
                    byte[] attribute = {0, 1, 0x10, (byte)0x90};
                    registry.setMenuEntryTextAttribute(item, attribute, (short)0, (short)b[2]);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
