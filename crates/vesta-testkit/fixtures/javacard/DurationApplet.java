package vesta.demo;

import javacard.framework.*;
import javacardx.framework.time.*;
import javacardx.security.SensitiveResult;

public final class DurationApplet extends Applet {
    private final TimeDuration value = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_PERSISTENT, (short)-1300, TimeDuration.MILLIS);
    private final TimeDuration step = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);

    private final TimeDuration stamp = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);

    public static void install(byte[] b, short off, byte length) {
        new DurationApplet().register(b, (short)(off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short unit = b[2];
        short n;
        try {
            switch (b[1]) {
            case 0x10:
                n = apdu.setIncomingAndReceive();
                value.set(b, (short)5, n, unit);
                return;
            case 0x11:
                n = b[3];
                value.toBytes(b, (short)0, n, unit);
                apdu.setOutgoingAndSend((short)0, n);
                return;
            case 0x12:
                b[0] = (byte)value.getByteLength(unit);
                b[1] = (byte)(value.isNegative() ? 1 : 0);
                b[2] = value.getMemoryType();
                b[3] = step.getMemoryType();
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x13:
                step.reset().plus((short)b[3], unit);
                value.plus(step);
                n = value.compareTo(step);
                SensitiveResult.assertEquals(n);
                b[0] = (byte)n;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x14:
                JCSystem.beginTransaction();
                value.abs().minus(step).minus((short)1, unit).neg();
                JCSystem.abortTransaction();
                return;
            case 0x16:
                SysTime.uptime(step);
                return;
            case 0x17:
                SysTime.uptime(stamp);
                n = stamp.compareTo(step);
                SensitiveResult.assertEquals(n);
                b[0] = (byte)n;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x18:
                step.toBytes(b, (short)0, (short)8, TimeDuration.MICROS);
                apdu.setOutgoingAndSend((short)0, (short)8);
                return;
            case 0x15:
                value.neg();
                return;
            default:
                ISOException.throwIt((short)0x6d00);
            }
        } catch (DateTimeException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        } catch (ArithmeticException e) {
            ISOException.throwIt((short)0x6f10);
        } catch (IndexOutOfBoundsException e) {
            ISOException.throwIt((short)0x6f11);
        }
    }
}
