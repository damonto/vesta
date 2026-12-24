package vesta.frameworkclient;

import javacard.framework.*;
import vesta.frameworklib.FrameworkCalls;
import vesta.frameworkbridge.FrameworkBridge;

public final class FrameworkClient extends Applet {
    private byte lastParameter;
    private FrameworkCalls.Marker saved;
    private FrameworkCalls.Marker[] items;
    private final byte[] data = new byte[2];

    public static void install(byte[] params, short offset, byte length) {
        new FrameworkClient().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        lastParameter = parameter;
        return super.getShareableInterfaceObject(client, parameter);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte ins = apdu.getBuffer()[1];
        short value;
        switch (ins) {
        case 1: value = FrameworkCalls.change(data, false); break;
        case 2: value = FrameworkCalls.change(data, true); break;
        case 3: value = FrameworkCalls.reason((short)0x6281); break;
        case 4: value = FrameworkBridge.catchMarker(new FrameworkCalls.Marker()); break;
        case 6: value = FrameworkBridge.checkArray(); break;
        case 7:
            byte count = (byte)apdu.setIncomingAndReceive();
            value = (short)(FrameworkCalls.ask(apdu.getBuffer(), count, (byte)37) == null ? 1 : 0);
            break;
        case 8:
            saved = FrameworkCalls.make((short)0x4567);
            value = saved.value();
            break;
        case 9: value = saved.value(); break;
        case 10: value = FrameworkCalls.catchFresh((short)0x6234); break;
        case 11:
            value = FrameworkCalls.classify(apdu) == 1 && FrameworkCalls.classify(null) == 0
                ? FrameworkCalls.classify(saved) : (short)0;
            break;
        case 12: value = FrameworkCalls.readReason(new LocalReason((short)0x6300)); break;
        case 13: items = FrameworkCalls.makeArray((short)0x4568); value = items[0].value(); break;
        case 14: value = items[0].value(); break;
        case 15:
            value = FrameworkCalls.askDirect(this, (byte)23) == null ? lastParameter : (short)0;
            break;
        default: value = Util.getShort(data, (short)0);
        }
        FrameworkBridge.reply(apdu, value);
    }

    private static final class LocalReason extends CardRuntimeException {
        LocalReason(short code) { super(code); }
        public short getReason() { return (short)(super.getReason() + 1); }
    }
}
