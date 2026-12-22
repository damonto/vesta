package vesta.demo;

import javacard.framework.*;
import uicc.access.*;

public final class FileViewApplet extends Applet {
    private FileView view;
    private FileView transientView;
    private byte[] installFcp;
    private short installLength;
    private short[] matches = new short[5];

    private FileViewApplet(byte[] installData, short installOffset, byte marker) {
        if (UICCSystem.getTheUICCView((byte)0) != null) ISOException.throwIt((short)0x6f30);
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        view = UICCSystem.getTheUICCView((byte)0);
        if (view != null) {
            installFcp = new byte[120];
            try {
                installLength = view.status(installFcp, (short)0, (short)120);
            } catch (UICCException e) {
                // The standalone profile interpreter may have no card FCP provider.
                if (e.getReason() != UICCException.INTERNAL_ERROR) throw e;
            }
        }
        if (marker != 0) {
            byte[] value = new byte[1];
            value[0] = marker;
            view.select((short)0x2f36);
            view.updateBinary((short)2, value, (short)0, (short)1);
            value[0] = 0;
            view.readBinary((short)2, value, (short)0, (short)1);
            // Only the rollback fixture throws after observing its own write.
            if (value[0] == (byte)0x52) {
                view.deactivateFile();
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            view.select((short)0x3f00);
        }
    }

    public static void install(byte[] args, short offset, byte length) {
        short privileges = (short)(offset + 1 + args[offset]);
        short parameters = (short)(privileges + 1 + args[privileges]);
        byte marker = 0;
        if (args[parameters] == 1) marker = args[(short)(parameters + 1)];
        new FileViewApplet(args, offset, marker);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (view == null) ISOException.throwIt((short)0x6982);
        try {
            switch (b[1]) {
                case 0x40:
                    short end = view.readBinary((short)(b[2] & 255), b, (short)5, (short)(b[3] & 255));
                    apdu.setOutgoingAndSend((short)5, (short)(end - 5));
                    return;
                case 0x41:
                    view.select(Util.getShort(b, (short)2));
                    return;
                case 0x42:
                    FileView another = UICCSystem.getTheUICCView(JCSystem.CLEAR_ON_RESET);
                    another.readBinary((short)0, b, (short)5, (short)1);
                    return;
                case 0x43:
                    view.select(b[3]);
                    return;
                case 0x44:
                    transientView = UICCSystem.getTheUICCView(b[2]);
                    transientView.select((short)0x2fe2);
                    return;
                case 0x45:
                    transientView.readBinary((short)0, b, (short)0, (short)1);
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x46:
                    b[0] = (byte)0x55;
                    b[1] = (byte)0x66;
                    try {
                        view.readBinary((short)9, b, (short)0, (short)2);
                    } catch (UICCException failure) {
                        if (failure.getReason() != UICCException.OUT_OF_FILE_BOUNDARIES) throw failure;
                    }
                    apdu.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x47:
                    short recordEnd = view.readRecord((short)(b[2] & 255), (byte)(b[3] & 15),
                        (short)((b[3] & 255) >> 4),
                        b, (short)5, (short)2);
                    apdu.setOutgoingAndSend((short)5, (short)(recordEnd - 5));
                    return;
                case 0x48:
                case 0x49:
                    short received = apdu.setIncomingAndReceive();
                    if (received < 3) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    boolean rollback = b[1] == 0x49;
                    if (rollback) JCSystem.beginTransaction();
                    short count = view.searchRecord(b[3], (short)(b[2] & 255),
                        Util.getShort(b, (short)5), b, (short)8, (short)(received - 3),
                        matches, (short)1, (short)b[7]);
                    if (rollback) JCSystem.abortTransaction();
                    for (short i = 0; i < count; i++) {
                        b[i] = (byte)matches[(short)(1 + i)];
                    }
                    apdu.setOutgoingAndSend((short)0, count);
                    return;
                case 0x4a:
                    short selected = view.select(Util.getShort(b, (short)2), b, (short)5, (short)120);
                    apdu.setOutgoingAndSend((short)5, selected);
                    return;
                case 0x4b:
                    short written = view.status(b, (short)5, (short)(b[3] & 255));
                    apdu.setOutgoingAndSend((short)5, written);
                    return;
                case 0x4c:
                    try {
                        view.select(Util.getShort(b, (short)2), b, (short)-1, (short)1);
                    } catch (ArrayIndexOutOfBoundsException expected) {
                        return;
                    }
                    ISOException.throwIt((short)0x6f31);
                    return;
                case 0x4d:
                    Util.arrayCopyNonAtomic(installFcp, (short)0, b, (short)0, installLength);
                    apdu.setOutgoingAndSend((short)0, installLength);
                    return;
                case 0x4e:
                    JCSystem.beginTransaction();
                    view.select(Util.getShort(b, (short)2), installFcp, (short)0, (short)120);
                    JCSystem.abortTransaction();
                    return;
                case 0x4f:
                    try {
                        view.select(Util.getShort(b, (short)2), null, (short)0, (short)0);
                    } catch (NullPointerException expected) {
                        return;
                    }
                    ISOException.throwIt((short)0x6f32);
                    return;
                case 0x50:
                    short updateLength = apdu.setIncomingAndReceive();
                    short fileOffset = (short)(b[2] & 255);
                    byte transaction = b[3];
                    if (updateLength > 32 || updateLength != apdu.getIncomingLength()) {
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    }
                    if (transaction < 0 || transaction > 2) ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                    if (transaction != 0) JCSystem.beginTransaction();
                    view.updateBinary(fileOffset, b, (short)5, updateLength);
                    view.readBinary(fileOffset, b, (short)48, updateLength);
                    if (Util.arrayCompare(b, (short)5, b, (short)48, updateLength) != 0) {
                        ISOException.throwIt((short)0x6f33);
                    }
                    if (transaction == 1) JCSystem.abortTransaction();
                    if (transaction == 2) JCSystem.commitTransaction();
                    return;
                case 0x51:
                    // P1 record, P2 mode. CData holds transaction mode, record offset and bytes.
                    short inputSize = apdu.setIncomingAndReceive();
                    if (inputSize < 2 || inputSize != apdu.getIncomingLength()) {
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    }
                    byte recordTransaction = b[5];
                    if (recordTransaction < 0 || recordTransaction > 2) {
                        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                    }
                    if (recordTransaction != 0) JCSystem.beginTransaction();
                    view.updateRecord((short)(b[2] & 255), b[3], (short)(b[6] & 255),
                        b, (short)7, (short)(inputSize - 2));
                    if (recordTransaction == 1) JCSystem.abortTransaction();
                    if (recordTransaction == 2) JCSystem.commitTransaction();
                    return;
                case 0x52:
                    // P2 is the response offset. The first input byte selects the transaction.
                    short size = apdu.setIncomingAndReceive();
                    if (size < 1 || size != apdu.getIncomingLength()) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    byte increaseTransaction = b[5];
                    short responseOffset = (short)(b[3] & 255);
                    begin(increaseTransaction);
                    short result = view.increase(b, (short)6, (short)(size - 1), b, responseOffset);
                    finish(increaseTransaction);
                    if (increaseTransaction != 1) apdu.setOutgoingAndSend(responseOffset, result);
                    return;
                case 0x53:
                case 0x54:
                    byte lifecycleTransaction = b[3];
                    begin(lifecycleTransaction);
                    if (b[1] == 0x53) view.deactivateFile();
                    else view.activateFile();
                    finish(lifecycleTransaction);
                    return;
                case 0x56:
                    try {
                        view.increase(b, (short)0, (short)1, installFcp,
                            (short)(installFcp.length - 3));
                    } catch (ArrayIndexOutOfBoundsException expected) {
                        return;
                    }
                    ISOException.throwIt((short)0x6f34);
                    return;
                case 0x55:
                    // Mutate overlapping ranges and rotate twice, then leave the transaction open.
                    JCSystem.beginTransaction();
                    view.select((short)0x2f31);
                    view.updateBinary((short)1, b, (short)0, (short)3);
                    view.updateBinary((short)2, b, (short)0, (short)3);
                    view.select((short)0x2f33);
                    view.updateRecord((short)0, (byte)3, (short)1, b, (short)0, (short)2);
                    view.updateRecord((short)0, (byte)3, (short)0, b, (short)0, (short)3);
                    view.deactivateFile();
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
        } catch (SystemException e) {
            ISOException.throwIt((short)(0x6e00 | e.getReason()));
        } catch (UICCException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }

    private static void begin(byte mode) {
        if (mode < 0 || mode > 2) ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        if (mode != 0) JCSystem.beginTransaction();
    }

    private static void finish(byte mode) {
        if (mode == 1) JCSystem.abortTransaction();
        if (mode == 2) JCSystem.commitTransaction();
    }
}
