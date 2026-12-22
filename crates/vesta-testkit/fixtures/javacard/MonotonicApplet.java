package vesta.demo;

import javacard.framework.*;
import javacardx.security.SensitiveResult;
import javacardx.security.util.MonotonicCounter;

public final class MonotonicApplet extends Applet {
    private final MonotonicCounter total = MonotonicCounter.getInstance((short)8, JCSystem.MEMORY_TYPE_PERSISTENT);
    private final MonotonicCounter session = MonotonicCounter.getInstance((short)1, JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
    private final MonotonicCounter selection = MonotonicCounter.getInstance((short)2, JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);

    public static void install(byte[] b, short off, byte len) { new MonotonicApplet().register(b, (short)(off + 1), b[off]); }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        byte ins = b[1];
        byte mode = b[3];
        MonotonicCounter counter = b[2] == 0 ? total : (b[2] == 1 ? session : selection);
        short at = ISO7816.OFFSET_CDATA;
        short len = apdu.setIncomingAndReceive();
        try {
            switch (ins) {
                case 0x30:
                    len = (short)(counter.get(b, at) - at);
                    break;
                case 0x31:
                    if (mode == 1) JCSystem.beginTransaction();
                    short increment = counter.incrementBy(Util.getShort(b, at));
                    SensitiveResult.assertEquals(increment);
                    if (mode == 1) JCSystem.abortTransaction();
                    return;
                case 0x32:
                    short end = counter.setValue(b, at, len);
                    SensitiveResult.assertEquals(end);
                    return;
                case 0x33:
                    short order = counter.compareTo(b, at, len);
                    SensitiveResult.assertEquals(order);
                    b[at] = (byte)order;
                    b[(short)(at+1)] = (byte)counter.compareTo(session);
                    SensitiveResult.assertEquals(b[(short)(at+1)]);
                    boolean max = counter.equalsMax();
                    if (max) SensitiveResult.assertTrue(); else SensitiveResult.assertFalse();
                    b[(short)(at+2)] = (byte)(max ? 1 : 0);
                    b[(short)(at+3)] = (byte)counter.getSize();
                    b[(short)(at+4)] = counter.getMemoryType();
                    len = 5;
                    break;
                case 0x34:
                    MonotonicCounter.getInstance((short)b[3], b[2]);
                    return;
                default: ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED); return;
            }
        } catch (ArithmeticException e) { ISOException.throwIt((short)0x6a80); return; }
          catch (ArrayIndexOutOfBoundsException e) { ISOException.throwIt((short)0x6700); return; }
          catch (SystemException e) { ISOException.throwIt((short)(0x6f00 | e.getReason())); return; }
        apdu.setOutgoingAndSend(at, len);
    }
}
