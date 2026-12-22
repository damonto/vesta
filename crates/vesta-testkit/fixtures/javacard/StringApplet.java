package vesta.demo;

import javacard.framework.*;
import javacardx.framework.string.StringUtil;
import javacardx.framework.string.StringException;

public final class StringApplet extends Applet {
    private final byte[] saved = new byte[16];

    public static void install(byte[] data, short offset, byte length) {
        new StringApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n = apdu.setIncomingAndReceive();
        short p = apdu.getOffsetCdata();
        short split = (short)(b[ISO7816.OFFSET_P1] & 0xff);
        short result = 0;
        byte ins = b[ISO7816.OFFSET_INS];
        byte p2 = b[ISO7816.OFFSET_P2];
        try {
            switch (ins) {
            case 0x40: result = (short)(StringUtil.check(b, p, n) ? 1 : 0); break;
            case 0x41: result = (short)(StringUtil.parseBoolean(b, p, n) ? 1 : 0); break;
            case 0x42: result = StringUtil.indexOf(b, p, split, b, (short)(p + split), (short)(n - split)); break;
            case 0x43: result = StringUtil.compare(b[ISO7816.OFFSET_P2] != 0, b, p, split, b, (short)(p + split), (short)(n - split)); break;
            case 0x44: result = StringUtil.codePointCount(b, p, n); break;
            case 0x45:
                try {
                    result = StringUtil.offsetByCodePoints(b, p, n, split, b[ISO7816.OFFSET_P2]);
                } catch (IndexOutOfBoundsException error) {
                    ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
                }
                break;
            case 0x46:
                result = (short)(StringUtil.startsWith(b, p, split, b, (short)(p + split),
                    (short)(n - split), b[ISO7816.OFFSET_P2]) ? 1 : 0);
                break;
            case 0x47:
                result = (short)(StringUtil.endsWith(b, p, split, b, (short)(p + split),
                    (short)(n - split), b[ISO7816.OFFSET_P2]) ? 1 : 0);
                break;
            case 0x48: result = StringUtil.codePointAt(b, p, n, split, b, p); break;
            case 0x49: result = StringUtil.codePointBefore(b, p, n, split, b, p); break;
            case 0x4a: result = StringUtil.toLowerCase(b, p, n, b, p); break;
            case 0x4b: result = StringUtil.toUpperCase(b, p, n, b, p); break;
            case 0x4c: result = StringUtil.trim(b, p, n, b, p); break;
            case 0x4d: result = StringUtil.substring(b, p, n, split, p2, b, p); break;
            case 0x4e: result = StringUtil.valueOf(split != 0, b, p); break;
            case 0x4f: result = StringUtil.valueOf(Util.getShort(b, p), b, p); break;
            case 0x50: result = StringUtil.parseShortInteger(b, p, n); break;
            case 0x51:
                short[] words = new short[4];
                StringUtil.parseLongInteger(b, p, n, words, (short)0);
                result = StringUtil.valueOf(words, b, p);
                break;
            case 0x52: result = StringUtil.convertTo(b, p, n, b, p, p2); break;
            case 0x53: result = StringUtil.convertFrom(b, p, n, b, p, p2); break;
            case 0x54: result = StringUtil.replace(b, p, split, b, (short)(p + split), p2, b,
                    (short)(p + split + p2), (short)(n - split - p2), b, p); break;
            case 0x55:
                if (split != 0) JCSystem.beginTransaction();
                result = StringUtil.toLowerCase(b, p, n, saved, (short)0);
                if (split != 0) JCSystem.abortTransaction();
                Util.arrayCopyNonAtomic(saved, (short)0, b, p, result);
                break;
            case 0x56:
                result = (short)4;
                Util.arrayCopyNonAtomic(saved, (short)0, b, p, result);
                break;
            default: ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (StringException error) {
            ISOException.throwIt((short)(0x6a00 | error.getReason()));
        }
        if (ins >= 0x48 && ins != 0x50) {
            apdu.setOutgoingAndSend(p, result);
            return;
        }
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
