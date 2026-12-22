package vesta.demo;

import javacard.framework.*;
import uicc.system.HandlerBuilder;
import uicc.toolkit.*;

public final class HandlerApplet extends Applet {
    private final EditHandler edit;
    private final BERTLVEditHandler ber;
    private HandlerApplet() {
        edit = (EditHandler)HandlerBuilder.buildTLVHandler(HandlerBuilder.EDIT_HANDLER, (short)260);
        byte[] raw = { 0, (byte)0x81, 2, (byte)0x80, 0x34, 1, 0 };
        ber = (BERTLVEditHandler)HandlerBuilder.buildTLVHandler(HandlerBuilder.BER_EDIT_HANDLER, (short)7, raw, (short)1, (short)6);
        ber.setTag((byte)0xd0);
    }
    public static void install(byte[] b, short off, byte len) { new HandlerApplet().register(b, (short)(off + 1), b[off]); }
    private short appendBoundary(byte[] buffer) {
        switch (buffer[2]) {
            case 0:
                edit.clear();
                edit.appendTLV((byte) 1, buffer, (short) 0, (short) 0);
                edit.findTLV((byte) 1, (byte) 1);
                break;
            case 1:
                // Two slices of the same array. P2 controls their combined length.
                edit.appendTLV((byte) 2, buffer, (short) 0, (short) 128,
                        buffer, (short) 0, (short) (buffer[3] & 0xff));
                break;
            case 2:
                edit.appendArray(buffer, (short) 0, (short) 1);
                break;
            case 3:
                edit.findTLV((byte) 2, (byte) 1);
                break;
            case 4:
                edit.clear();
                return 0;
            case 5:
                // Append a complete 03 01 5A element as raw data.
                buffer[0] = 3;
                buffer[1] = 1;
                buffer[2] = 0x5a;
                edit.appendArray(buffer, (short) 0, (short) 3);
                break;
        }
        Util.setShort(buffer, (short) 0, edit.getLength());
        Util.setShort(buffer, (short) 2, edit.getValueLength());
        return 4;
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n;
        try {
            switch (b[1]) {
                case 0x40:
                    b[0] = ber.findTLV((byte)1,(byte)1);
                    Util.setShort(b,(short)1,ber.getValueShort((short)0));
                    b[3] = ber.getTag();
                    b[4] = (byte)ber.getSize();
                    b[5] = ber.findTLV((byte)0x81,(byte)2);
                    b[6] = (byte)ber.getValueLength();
                    n = 7;
                    break;
                case 0x41:
                    edit.clear();
                    edit.appendTLV((byte)0x82,(byte)1,(short)0x2345);
                    edit.appendTLV((byte)2,(byte)0x89);
                    n = edit.copy(b,(short)0,edit.getLength());
                    break;
                case 0x42:
                    b[0] = edit.findTLV((byte)2,(byte)2);
                    b[1] = edit.getValueByte((short)0);
                    Util.setShort(b,(short)2,edit.getCapacity());
                    n = 4;
                    break;
                case 0x43:
                    JCSystem.beginTransaction();
                    edit.clear();
                    edit.appendTLV((byte)0x83,(short)0xffac);
                    JCSystem.abortTransaction();
                    b[0] = edit.getValueByte((short)0);
                    n = 1;
                    break;
                case 0x44:
                    ber.appendTLV((byte)1,(byte)0);
                    return;
                case 0x45:
                    edit.findAndCopyValue((byte)3,b,(short)0);
                    return;
                case 0x46:
                    b[0] = edit.getValueByte((short)0);
                    n = 1;
                    break;
                case 0x47:
                    edit.clear();
                    short received = apdu.setIncomingAndReceive();
                    edit.appendTLV((byte)0x83,b,apdu.getOffsetCdata(),received);
                    b[0] = edit.findTLV((byte)3,(byte)1);
                    Util.setShort(b,(short)1,edit.getLength());
                    Util.setShort(b,(short)3,edit.getValueLength());
                    b[5] = edit.getValueByte((short)(received-1));
                    n = 6;
                    break;
                case 0x48:
                    byte[] input = {2,1,(byte)0xab};
                    edit.clear();
                    edit.appendArray(input,(short)0,(short)3);
                    edit.appendTLV((byte)2,input,(short)0,(short)3,input,(short)1,(short)1);
                    edit.appendTLV((byte)2,(byte)0x55,input,(short)1,(short)2);
                    edit.appendTLV((byte)3,(short)0x1234,(short)0x5678);
                    edit.appendTLV((byte)4,(byte)0xa1,(byte)0xa2);
                    b[0] = edit.findAndCompareValue((byte)2,input,(short)2);
                    b[1] = edit.findAndCompareValue((byte)2,(byte)2,(short)0,input,(short)0,(short)3);
                    b[2] = edit.compareValue((short)1,input,(short)0,(short)1);
                    n = edit.findAndCopyValue((byte)2,(byte)3,(short)1,b,(short)3,(short)2);
                    n = edit.findAndCopyValue((byte)3,b,n);
                    n = edit.copyValue((short)1,b,n,(short)2);
                    break;
                case 0x49:
                    edit.findTLV((byte)2,(byte)0);
                    return;
                case 0x4a:
                    ber.findTLV((byte)1,(byte)1);
                    ber.getValueShort((short)1);
                    return;
                case 0x4b:
                    n = appendBoundary(b);
                    if (n == 0) return;
                    break;
                default: ISOException.throwIt((short)0x6d00);return;
            }
            apdu.setOutgoingAndSend((short)0,n);
        } catch (ToolkitException e) { ISOException.throwIt((short)(0x6f00 | e.getReason())); }
    }
}
