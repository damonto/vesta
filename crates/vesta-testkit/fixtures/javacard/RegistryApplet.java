package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class RegistryApplet extends Applet implements ToolkitInterface {
    private byte deliveries;
    private byte lookups;
    private short observed;

    private RegistryApplet(byte[] installData, short installOffset) {
        if (ToolkitRegistrySystem.getEntry() != null) ISOException.throwIt((short)0x6f10);
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        ToolkitRegistrySystem.getEntry().setEvent((short)1);
    }
    public static void install(byte[] args, short offset, byte length) {
        new RegistryApplet(args, offset);
    }
    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        if (caller != null || parameter != 1) return null;
        lookups++;
        return this;
    }
    public void processToolkit(short event) {
        if (event != 1) ISOException.throwIt((short)0x6f12);
        deliveries++;
        observed = TerminalProfile.getValue((short)15, (short)0);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        try {
            switch (b[1]) {
                case 0x40:
                    b[0] = deliveries;
                    b[1] = lookups;
                    b[2] = (byte)(registry.isEventSet((short)1) ? 1 : 0);
                    Util.setShort(b, (short)3, observed);
                    apdu.setOutgoingAndSend((short)0, (short)5);
                    return;
                case 0x41:
                    registry.clearEvent((short)1);
                    return;
                case 0x42:
                    registry.setEvent((short)1);
                    return;
                case 0x43:
                    JCSystem.beginTransaction();
                    registry.clearEvent((short)1);
                    JCSystem.abortTransaction();
                    return;
                case 0x44:
                    short[] list = {(short)1,(short)7};
                    registry.setEventList(list, (short)0, (short)2);
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
