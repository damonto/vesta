package vesta.appletcalls;

import javacard.framework.*;

public final class AppletCalls extends CallsBase implements Shareable {

    public static void install(byte[] params, short offset, byte length) {
        new AppletCalls().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (parameter == 99) return this;
        if (parameter == 100) ISOException.throwIt((short)0x6333);
        return super.getShareableInterfaceObject(client, (byte)(parameter - 1));
    }

    private static Shareable ask(Applet receiver, byte parameter) {
        return receiver.getShareableInterfaceObject(null, parameter);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        switch (data[1]) {
        case 1:
            try {
                Applet.install(data, (short)0, (byte)0);
            } catch (ISOException ex) {
                Util.setShort(data, (short)0, ex.getReason());
                apdu.setOutgoingAndSend((short)0, (short)2);
            }
            return;
        case 2:
            if (ask(this, (byte)42) == null) data[0] = calls;
            break;
        case 5:
            data[0] = (byte)(ask(this, (byte)99) == this ? 1 : 0);
            break;
        case 6:
            ask(this, (byte)100);
            return;
        case 4:
            data[0] = calls;
            break;
        case 3:
            try {
                ask(null, (byte)1);
            } catch (NullPointerException ex) {
                data[0] = 3;
            }
            break;
        }
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
