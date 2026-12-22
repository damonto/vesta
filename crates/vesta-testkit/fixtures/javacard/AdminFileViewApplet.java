package vesta.demo;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import uicc.access.FileView;
import uicc.access.UICCException;
import uicc.access.UICCSystem;
import uicc.access.fileadministration.AdminException;
import uicc.access.fileadministration.AdminFileView;
import uicc.access.fileadministration.AdminFileViewBuilder;
import uicc.system.HandlerBuilder;
import uicc.toolkit.ViewHandler;

public final class AdminFileViewApplet extends Applet {
    private AdminFileView admin;
    private FileView reader;

    public static void install(byte[] params, short offset, byte length) {
        if (AdminFileViewBuilder.getTheUICCAdminFileView((byte)0) != null) {
            ISOException.throwIt((short)0x6f30);
        }
        new AdminFileViewApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
                case 0x40:
                    admin = AdminFileViewBuilder.getTheUICCAdminFileView(b[2]);
                    break;
                case 0x41:
                    short size = apdu.setIncomingAndReceive();
                    admin = AdminFileViewBuilder.getTheAdminFileView(b, (short)5, (byte)size, b[2]);
                    break;
                case 0x42:
                    short length = apdu.setIncomingAndReceive();
                    AID name = new AID(b, (short)5, (byte)length);
                    admin = AdminFileViewBuilder.getTheAdminFileView(name, b[2]);
                    break;
                case 0x43:
                    admin.select(Util.getShort(b, (short)2));
                    return;
                case 0x44:
                    short count = admin.readBinary((short)0, b, (short)0, (short)(b[3] & 255));
                    apdu.setOutgoingAndSend((short)0, count);
                    return;
                case 0x45:
                    b[0] = b[2];
                    JCSystem.beginTransaction();
                    admin.updateBinary((short)0, b, (short)0, (short)1);
                    if (b[3] == 0) JCSystem.commitTransaction();
                    else JCSystem.abortTransaction();
                    return;
                case 0x46:
                    FileView ordinary = UICCSystem.getTheUICCView((byte)0);
                    if (ordinary == null) ISOException.throwIt((short)0x6985);
                    ordinary.select((short)0x2fe2);
                    ordinary.readBinary((short)0, b, (short)0, (short)1);
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x47:
                    // Invoke the parent interface while keeping the administrative receiver.
                    FileView inherited = admin;
                    inherited.readBinary((short)0, b, (short)0, (short)1);
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x48:
                    short received = apdu.setIncomingAndReceive();
                    ViewHandler parameters = HandlerBuilder.buildTLVHandler(
                            HandlerBuilder.EDIT_HANDLER, received, b, (short)5, received);
                    if (b[3] != 2) JCSystem.beginTransaction();
                    admin.resizeFile(parameters);
                    if (b[3] == 0) JCSystem.commitTransaction();
                    if (b[3] == 1) JCSystem.abortTransaction();
                    return;
                case 0x49:
                    reader = UICCSystem.getTheUICCView(JCSystem.NOT_A_TRANSIENT_OBJECT);
                    if (reader == null) ISOException.throwIt((short)0x6985);
                    reader.select(Util.getShort(b, (short)2));
                    return;
                case 0x4a:
                    short end = reader.readRecord((short)0, b[3], (short)0, b, (short)5, (short)1);
                    apdu.setOutgoingAndSend((short)5, (short)(end - 5));
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
            if (admin == null) ISOException.throwIt((short)0x6985);
        } catch (UICCException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        } catch (AdminException e) {
            ISOException.throwIt((short)(0x6d00 | e.getReason()));
        } catch (SystemException e) {
            ISOException.throwIt((short)(0x6e00 | e.getReason()));
        }
    }
}
