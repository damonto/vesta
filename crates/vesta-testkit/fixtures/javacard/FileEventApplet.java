package vesta.demo;

import javacard.framework.*;
import uicc.access.*;
import uicc.toolkit.*;

public final class FileEventApplet extends Applet implements ToolkitInterface {
    private byte calls;
    private short position, length, fid;
    private byte aidLength, thirdUpdate;
    private static final short EVENT = ToolkitConstants.EVENT_EXTERNAL_FILE_UPDATE;

    public static void install(byte[] args, short offset, byte length) {
        new FileEventApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return client == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event != EVENT) return;
        EnvelopeHandler h = EnvelopeHandlerSystem.getTheHandler();
        if (h.getTag() != (byte)0xd8 || h.findTLV((byte)2, (byte)1) == 0
                || h.getValueShort((short)0) != (short)0x8281) return;
        if (h.findTLV((byte)0x12, (byte)1) == 0 || h.getValueByte((short)0) != 1) return;
        fid = h.getValueShort((short)(h.getValueLength() - 2));
        aidLength = h.findTLV((byte)0x2f, (byte)1) == 0 ? 0 : (byte)h.getValueLength();
        h.findTLV((byte)0x3b, (byte)1);
        if (h.getValueLength() == 4) {
            position = h.getValueShort((short)0);
            length = h.getValueShort((short)2);
        } else {
            position = (short)(h.getValueByte((short)0) & 255);
            length = h.findTLV((byte)0x3b, (byte)2) == 0 ? -1 : (short)(h.getValueByte((short)0) & 255);
        }
        thirdUpdate = h.findTLV((byte)0x3b, (byte)3) == 0 ? 0 : h.getValueByte((short)0);
        calls++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry r = ToolkitRegistrySystem.getEntry();
        switch (b[1]) {
            case 0x40:
            case 0x41:
                short len = apdu.setIncomingAndReceive();
                short aid = (short)(b[2] & 255);
                byte[] name = aid == 0 ? null : b;
                if (b[1] == 0x40) r.registerFileEvent(EVENT, b, (short)(5+aid), (short)(len-aid), name, (short)5, (byte)aid);
                else r.deregisterFileEvent(EVENT, b, (short)(5+aid), (short)(len-aid), name, (short)5, (byte)aid);
                return;
            case 0x42:
            case 0x43:
                FileView view = UICCSystem.getTheUICCView(JCSystem.CLEAR_ON_RESET);
                view.select(Util.getShort(b, (short)2));
                if (b[1] == 0x42) r.registerFileEvent(EVENT, view);
                else r.deregisterFileEvent(EVENT, view);
                return;
            case 0x44:
                JCSystem.beginTransaction();
                r.clearEvent(EVENT);
                JCSystem.abortTransaction();
                return;
            case 0x45:
                r.clearEvent(EVENT);
                return;
            case 0x46:
                b[0] = calls;
                b[1] = (byte)(r.isEventSet(EVENT) ? 1 : 0);
                Util.setShort(b, (short)2, fid);
                Util.setShort(b, (short)4, position);
                Util.setShort(b, (short)6, length);
                b[8] = aidLength;
                apdu.setOutgoingAndSend((short)0,(short)9);
                return;
            case 0x47:
                b[0] = thirdUpdate;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
