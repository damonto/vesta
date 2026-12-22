package vesta.demo;

import javacard.framework.*;
import uicc.access.*;

public final class AdfViewApplet extends Applet {
    private FileView view;
    private AID named;

    public static void install(byte[] args, short offset, byte length) {
        new AdfViewApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
                case 0x40:
                    apdu.setIncomingAndReceive();
                    view = UICCSystem.getTheFileView(b, (short)5, b[3], b[2]);
                    break;
                case 0x41:
                    view = UICCSystem.getTheFileView(JCSystem.getAID(), b[2]);
                    break;
                case 0x42:
                    view = UICCSystem.getTheFileView((AID)null, b[2]);
                    break;
                case 0x43:
                    view = UICCSystem.getTheFileView((byte[])null, (short)0, (byte)5, b[2]);
                    break;
                case 0x44:
                    view.select(Util.getShort(b, (short)2));
                    return;
                case 0x45:
                    short end = view.readBinary((short)0, b, (short)0, (short)1);
                    apdu.setOutgoingAndSend((short)0, end);
                    return;
                case 0x47:
                    apdu.setIncomingAndReceive();
                    named = new AID(b, (short)5, b[3]);
                    view = UICCSystem.getTheFileView(named, b[2]);
                    break;
                case 0x48:
                    view = UICCSystem.getTheFileView(named, b[2]);
                    break;
                case 0x49:
                    short size = (short)(named.getBytes(b, (short)0) & 255);
                    apdu.setOutgoingAndSend((short)0, size);
                    return;
                case 0x46:
                    view.select(b[3]);
                    return;
                case 0x4a:
                    short selected = view.select(Util.getShort(b, (short)2), b, (short)5, (short)120);
                    apdu.setOutgoingAndSend((short)5, selected);
                    return;
                case 0x4b:
                    short written = view.status(b, (short)5, (short)120);
                    apdu.setOutgoingAndSend((short)5, written);
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
            if (view == null) ISOException.throwIt((short)0x6985);
        } catch (SystemException e) {
            ISOException.throwIt((short)(0x6e00 | e.getReason()));
        } catch (UICCException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        } catch (NullPointerException e) {
            ISOException.throwIt((short)0x6e10);
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt((short)0x6e11);
        }
    }
}
