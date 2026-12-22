package vesta.demo;

import javacard.framework.*;
import javacardx.framework.util.ArrayLogic;
import javacardx.framework.util.UtilException;

public final class ArrayLogicApplet extends Applet {
    private short[] words = new short[3];

    public static void install(byte[] params, short offset, byte length) {
        new ArrayLogicApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buf = command.getBuffer();
        short n = command.setIncomingAndReceive();
        short pos = ISO7816.OFFSET_CDATA;
        byte ins = buf[ISO7816.OFFSET_INS];
        try {
            switch (ins) {
                case 0x40:
                    ArrayLogic.arrayCopyRepack(buf, pos, n, words, (short)0);
                    break;
                case 0x41:
                    JCSystem.beginTransaction();
                    ArrayLogic.arrayCopyRepackNonAtomic(buf, pos, n, words, (short)1);
                    JCSystem.abortTransaction();
                    break;
                case 0x42:
                case 0x43:
                    JCSystem.beginTransaction();
                    if (ins == 0x42) ArrayLogic.arrayFillGeneric(words, (short)1, (short)2, words, (short)0);
                    else ArrayLogic.arrayFillGenericNonAtomic(words, (short)1, (short)2, words, (short)0);
                    JCSystem.abortTransaction();
                    break;
                case 0x44:
                    short index = ArrayLogic.arrayFindGeneric(words, (short)0, buf, pos);
                    Util.setShort(buf, (short)0, index);
                    command.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x45:
                    buf[0] = ArrayLogic.arrayCompareGeneric(words, (short)0, words, (short)1, (short)1);
                    command.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x46:
                    ArrayLogic.arrayFillGeneric(words, (short)0, (short)1, buf, pos);
                    break;
                case 0x47:
                    ArrayLogic.arrayCopyRepack(words, (short)0, (short)2, words, (short)1);
                    break;
                case 0x48:
                    ArrayLogic.arrayFindGeneric(this, (short)0, buf, pos);
                    break;
                case 0x49:
                    ArrayLogic.arrayFindGeneric(null, (short)0, buf, pos);
                    break;
                case 0x4a:
                    break;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
            short end = ArrayLogic.arrayCopyRepack(words, (short)0, (short)3, buf, (short)0);
            command.setOutgoingAndSend((short)0, end);
        } catch (UtilException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        } catch (NullPointerException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }
}
