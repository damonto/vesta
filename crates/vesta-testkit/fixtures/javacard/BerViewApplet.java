package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.SystemException;
import javacard.framework.Util;
import uicc.system.HandlerBuilder;
import uicc.toolkit.BERTLVEditHandler;
import uicc.toolkit.BERTLVViewHandler;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ViewHandler;

public final class BerViewApplet extends Applet {
    private final BERTLVEditHandler edit;
    private final byte[] value = new byte[253];

    private BerViewApplet() {
        edit = (BERTLVEditHandler) HandlerBuilder.buildTLVHandler(
                HandlerBuilder.BER_EDIT_HANDLER, (short) 256);
    }

    public static void install(byte[] data, short offset, byte length) {
        new BerViewApplet().register(data, (short)(offset + 1), data[offset]);
    }

    private void build(APDU apdu, byte[] buffer) {
        try {
            byte kind = buffer[2];
            short capacity = buffer[3];
            ViewHandler view;
            if (buffer[1] == 0x41) {
                view = HandlerBuilder.buildTLVHandler(kind, capacity);
            } else {
                apdu.setIncomingAndReceive();
                byte[] source = value;
                short offset = buffer[5];
                short length = buffer[6];
                value[0] = 1;
                value[1] = 1;
                value[2] = 0x5a;
                if (buffer[7] == 1) source = null;
                if (buffer[7] == 2) source = buffer;
                view = HandlerBuilder.buildTLVHandler(kind, capacity, source, offset, length);
                value[2] = 0;
                buffer[2] = 0;
            }
            short count = view.copy(buffer, (short) 0, view.getLength());
            Util.setShort(buffer, count, view.getCapacity());
            apdu.setOutgoingAndSend((short) 0, (short) (count + 2));
        } catch (SystemException e) {
            ISOException.throwIt((short) (0x6f00 | e.getReason()));
        } catch (ToolkitException e) {
            ISOException.throwIt((short) (0x6e00 | e.getReason()));
        } catch (NullPointerException e) {
            ISOException.throwIt((short) 0x6d01);
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt((short) 0x6d02);
        }
    }

    private void copy(APDU apdu, byte[] buffer) {
        try {
            byte operation = buffer[2];
            ViewHandler view = edit;
            short end;
            switch (operation) {
                case 0:
                    edit.clear();
                    edit.appendTLV((byte) 0x81, (short) 0x80ff);
                    edit.appendTLV((byte) 1, (short) 0x7f01);
                    view.findTLV((byte) 1, (byte) 2);
                    // Copy the list even though the second element is current.
                    buffer[0] = 0x55;
                    end = view.copy(buffer, (short) 1, (short) 6);
                    break;
                case 1:
                    buffer[0] = 0x55;
                    end = view.copyValue((short) 1, buffer, (short) 1, (short) 1);
                    break;
                case 2:
                    // First occurrence, ignoring the comprehension-required flag.
                    buffer[0] = 0x55;
                    end = view.findAndCopyValue((byte) 1, buffer, (short) 1);
                    break;
                case 3:
                    value[0] = 0x55;
                    end = view.findAndCopyValue((byte) 0x81, (byte) 2, (short) 0,
                            value, (short) 1, (short) 2);
                    Util.arrayCopyNonAtomic(value, (short) 0, buffer, (short) 0, end);
                    break;
                case 4:
                    end = view.copyValue((short) 2, buffer, (short) 0, (short) 0);
                    break;
                case 5:
                    end = view.findAndCopyValue((byte) 1, (byte) 1, (short) 1,
                            buffer, (short) 0, (short) 2);
                    break;
                case 6:
                    end = view.findAndCopyValue((byte) 2, buffer, (short) 0);
                    break;
                case 7:
                    end = view.copy(buffer, (short) 0, (short) 9);
                    break;
                case 8:
                    end = view.findAndCopyValue((byte) 1, (byte) 0, (short) 0,
                            buffer, (short) 0, (short) 1);
                    break;
                case 9:
                    end = view.findAndCopyValue((byte) 1, null, (short) 0);
                    break;
                default:
                    end = view.findAndCopyValue((byte) 1, value, (short) 252);
                    break;
            }
            Util.setShort(buffer, end, end);
            apdu.setOutgoingAndSend((short) 0, (short) (end + 2));
        } catch (ToolkitException e) {
            ISOException.throwIt((short) (0x6e00 | e.getReason()));
        } catch (NullPointerException e) {
            ISOException.throwIt((short) 0x6d01);
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt((short) 0x6d02);
        }
    }

    private void compare(APDU apdu, byte[] buffer) {
        ViewHandler view = edit;
        apdu.setIncomingAndReceive();
        short data = apdu.getOffsetCdata();
        short start = buffer[data];
        short length = buffer[(short) (data + 1)];
        short at = (short) (data + 2);
        byte result;
        try {
            switch (buffer[1]) {
                case 0x44:
                    result = view.compareValue(start, buffer, at, length);
                    break;
                case 0x45:
                    result = view.findAndCompareValue(buffer[2], buffer, at);
                    break;
                default:
                    result = view.findAndCompareValue(buffer[2], buffer[3], start,
                            buffer, at, length);
                    break;
            }
            buffer[0] = result;
            Util.setShort(buffer, (short) 1, view.getValueLength());
            buffer[3] = view.getValueByte((short) 1);
            Util.setShort(buffer, (short) 4, view.getValueShort((short) 0));
            apdu.setOutgoingAndSend((short) 0, (short) 6);
        } catch (ToolkitException e) {
            ISOException.throwIt((short) (0x6e00 | e.getReason()));
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt((short) 0x6d02);
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] >= 0x44 && buffer[1] <= 0x46) {
            compare(apdu, buffer);
            return;
        }
        if (buffer[1] == 0x43) {
            copy(apdu, buffer);
            return;
        }
        if (buffer[1] == 0x41 || buffer[1] == 0x42) {
            build(apdu, buffer);
            return;
        }
        edit.clear();
        edit.setTag(buffer[2]);
        short length = (short) (buffer[3] & 0xff);
        if (length != 0) edit.appendTLV((byte) 1, value, (short) 0, length);
        BERTLVViewHandler view = edit;
        buffer[0] = view.getTag();
        Util.setShort(buffer, (short) 1, view.getLength());
        Util.setShort(buffer, (short) 3, view.getSize());
        apdu.setOutgoingAndSend((short) 0, (short) 5);
    }
}
