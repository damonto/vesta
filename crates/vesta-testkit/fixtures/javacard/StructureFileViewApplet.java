package vesta.demo;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.access.UICCException;
import uicc.access.fileadministration.AdminException;
import uicc.access.fileadministration.AdminFileView;
import uicc.access.fileadministration.AdminFileViewBuilder;
import uicc.system.HandlerBuilder;
import uicc.toolkit.ViewHandler;

public final class StructureFileViewApplet extends Applet implements ExportedCounter {
    private short count;
    private AdminFileView view;
    private AdminFileView previous;

    private StructureFileViewApplet(byte[] installData, short installOffset, byte operation) {
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        if (operation == 0) return;
        view = AdminFileViewBuilder.getTheUICCAdminFileView((byte)0);
        view.select((short)0x7f78);
        view.deleteFile((short)0x4f71);
        if (operation == 1) ISOException.throwIt((short)0x6a80);
    }

    public static void install(byte[] params, short offset, byte length) {
        short privileges = (short)(offset + 1 + params[offset]);
        short application = (short)(privileges + 1 + params[privileges]);
        byte operation = 0;
        if (params[application] == 1) operation = params[(short)(application + 1)];
        new StructureFileViewApplet(params, offset, operation);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return parameter == 5 ? this : null;
    }

    public short add(short delta) {
        count += delta;
        return count;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        try {
            switch (buffer[1]) {
                case 0x40:
                    previous = view;
                    view = AdminFileViewBuilder.getTheUICCAdminFileView((byte)0);
                    if (view == null) ISOException.throwIt((short)0x6985);
                    return;
                case 0x46:
                    short size = apdu.setIncomingAndReceive();
                    previous = view;
                    view = AdminFileViewBuilder.getTheAdminFileView(buffer, (short)5, (byte)size, buffer[2]);
                    if (view == null) ISOException.throwIt((short)0x6985);
                    return;
                case 0x47:
                    byte aidLength = (byte)apdu.setIncomingAndReceive();
                    AID aid = JCSystem.lookupAID(buffer, (short)5, aidLength);
                    ExportedCounter counter = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(aid, (byte)5);
                    JCSystem.beginTransaction();
                    if (buffer[2] == 0) counter.add((short)1);
                    view.deleteFile((short)0x4f71);
                    counter.add((short)1);
                    JCSystem.abortTransaction();
                    return;
                case 0x48:
                    Util.setShort(buffer, (short)0, count);
                    apdu.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x41:
                    view.select(Util.getShort(buffer, (short)2));
                    return;
                case 0x44:
                case 0x45:
                    AdminFileView target = buffer[1] == 0x44 ? view : previous;
                    short length = target.readBinary((short)0, buffer, (short)0, (short)(buffer[3] & 255));
                    apdu.setOutgoingAndSend((short)0, length);
                    return;
                case 0x42:
                case 0x43:
                    short received = apdu.setIncomingAndReceive();
                    byte transaction = buffer[3]; // 0 commit, 1 abort, 2 direct
                    if (transaction != 2) JCSystem.beginTransaction();
                    if (buffer[1] == 0x42) {
                        ViewHandler fcp = HandlerBuilder.buildTLVHandler(
                                HandlerBuilder.EDIT_HANDLER, received, buffer, (short)5, received);
                        view.createFile(fcp);
                    } else {
                        view.deleteFile(Util.getShort(buffer, (short)5));
                    }
                    if (transaction == 0) JCSystem.commitTransaction();
                    if (transaction == 1) JCSystem.abortTransaction();
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
        } catch (AdminException e) {
            ISOException.throwIt((short)(0x6d00 | e.getReason()));
        } catch (UICCException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
