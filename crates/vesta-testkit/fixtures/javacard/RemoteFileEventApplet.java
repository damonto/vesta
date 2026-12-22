package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

/** Checks the remote update envelope and exposes only callback counts and geometry. */
public final class RemoteFileEventApplet extends Applet implements ToolkitInterface {
    private short calls, firstPosition, secondPosition, firstLength;
    private byte files, aidLength;

    public static void install(byte[] args, short offset, byte length) {
        new RemoteFileEventApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return client == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != ToolkitConstants.EVENT_REMOTE_FILE_UPDATE) return;
        EnvelopeHandler h = EnvelopeHandlerSystem.getTheHandler();
        if (h.getTag() != (byte)0xd8 || h.findTLV((byte)2, (byte)1) == 0
                || h.getValueShort((short)0) != (short)0x8381) return;
        if (h.findTLV((byte)0x12, (byte)1) == 0) return;
        files = h.getValueByte((short)0);
        aidLength = h.findTLV((byte)0x2f, (byte)1) == 0 ? 0 : (byte)h.getValueLength();
        if (h.findTLV((byte)0x3b, (byte)1) == 0) return;
        firstPosition = h.getValueShort((short)0);
        firstLength = h.getValueShort((short)2);
        secondPosition = h.findTLV((byte)0x3b, (byte)2) == 0 ? -1 : h.getValueShort((short)0);
        calls++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry r = ToolkitRegistrySystem.getEntry();
        short event = b[3] == 0 ? ToolkitConstants.EVENT_REMOTE_FILE_UPDATE
                                : ToolkitConstants.EVENT_EXTERNAL_FILE_UPDATE;
        switch (b[1]) {
            case 0x40:
                short len = apdu.setIncomingAndReceive();
                short aid = (short)(b[2] & 255);
                r.registerFileEvent(event, b, (short)(5 + aid), (short)(len - aid),
                        aid == 0 ? null : b, (short)5, (byte)aid);
                return;
            case 0x41:
                r.clearEvent(event);
                return;
            case 0x42:
                b[0] = (byte)(r.isEventSet(event) ? 1 : 0);
                Util.setShort(b, (short)1, calls);
                b[3] = files;
                b[4] = aidLength;
                Util.setShort(b, (short)5, firstPosition);
                Util.setShort(b, (short)7, firstLength);
                Util.setShort(b, (short)9, secondPosition);
                apdu.setOutgoingAndSend((short)0, (short)11);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
