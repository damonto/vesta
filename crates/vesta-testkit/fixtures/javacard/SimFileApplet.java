package vesta.demo;

import javacard.framework.*;
import sim.access.*;
import sim.toolkit.*;

public final class SimFileApplet extends Applet implements ToolkitInterface {
    private byte callbackReason;
    private final byte[] scratch = new byte[1];

    private SimFileApplet(byte[] installData, short installOffset) {
        SIMSystem.getTheSIMView();
        register(installData, (short)(installOffset + 1), installData[installOffset]);
    }

    public static void install(byte[] b, short off, byte len) {
        new SimFileApplet(b, off);
        ToolkitRegistry.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(byte event) {
        SIMView view = SIMSystem.getTheSIMView();
        byte[] b = scratch;
        try {
            view.readBinary((short)0, b, (short)0, (short)1);
            callbackReason = 0;
        } catch (SIMViewException e) {
            callbackReason = (byte)e.getReason();
        }
        try {
            view.select((short)0x2fe2);
        } catch (SIMViewException e) {
            callbackReason = (byte)e.getReason();
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        SIMView view = SIMSystem.getTheSIMView();
        byte[] b = apdu.getBuffer();
        short fid = Util.getShort(b, (short)2);
        short length;
        try {
            switch (b[1]) {
            case 0x40:
                view.select(fid);
                return;
            case 0x41:
                length = SIMSystem.getTheSIMView().readBinary((short)0, b, (short)0, (short)2);
                break;
            case 0x42:
                b[0] = 0x61;
                b[0] = (byte)view.seek(b[2], b, (short)0, (short)1);
                length = 1;
                break;
            case 0x43:
                length = view.readRecord((short)0, (byte)4, (short)0, b, (short)0, (short)2);
                break;
            case 0x44:
                length = view.select(fid, b, (short)0, (short)7);
                break;
            case 0x45:
                length = view.status(b, (short)0, (short)7);
                apdu.setOutgoingAndSend((short)4, (short)(length - 4));
                return;
            case 0x47:
                SIMViewException allocated = new SIMViewException((short)9);
                JCSystem.beginTransaction();
                allocated.setReason((short)8);
                JCSystem.abortTransaction();
                throw allocated;
            case 0x46:
                b[0] = callbackReason;
                length = 1;
                break;
            case 0x48:
                view.updateBinary((short)0, b, (short)2, (short)2);
                return;
            case 0x49:
                view.updateRecord((short)1, (byte)4, (short)0, b, (short)2, (short)2);
                return;
            case 0x4a:
                b[0] = 0;
                b[1] = 0;
                b[2] = 1;
                length = view.increase(b, (short)0, b, (short)0);
                break;
            case 0x4b:
                view.invalidate();
                return;
            case 0x4c:
                view.rehabilitate();
                return;
            case 0x4d:
                length = view.readRecord((short)1, (byte)4, (short)0, b, (short)0, (short)2);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
            }
        } catch (SIMViewException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
            return;
        }
        apdu.setOutgoingAndSend((short)0, length);
    }
}
