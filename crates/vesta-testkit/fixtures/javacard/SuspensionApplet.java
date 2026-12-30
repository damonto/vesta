package vesta.demo;

import javacard.framework.*;
import uicc.suspendresume.*;
import uicc.toolkit.*;

// Two instances negotiate independently, including when neither is selected.
public final class SuspensionApplet extends Applet implements SuspendMechanism, SuspendConstants {
    private byte requests, operations, resumes, mode;
    private short minimum, maximum, accepted, limit;
    private byte[] state;

    public static void install(byte[] args, short offset, byte length) {
        SuspensionApplet app = new SuspensionApplet();
        app.state = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_RESET);
        app.limit = (short)0x04ff;
        app.register(args, (short)(offset + 1), args[offset]);
    }

    public short suspendRequest(byte minUnit, short min, byte maxUnit, short max) {
        requests++;
        minimum = Util.makeShort(minUnit, (byte)min);
        maximum = Util.makeShort(maxUnit, (byte)max);
        if (min < 0 || max < 0 || !JCSystem.isAppletActive(JCSystem.getAID()))
            return SUSPEND_REQUEST_REJECTED;
        try {
            ProactiveHandlerSystem.getTheHandler();
            return SUSPEND_REQUEST_REJECTED;
        } catch (ToolkitException e) {
            if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE)
                return SUSPEND_REQUEST_REJECTED;
        }
        if ((mode & 1) != 0) ISOException.throwIt((short)0x6a82);
        if ((mode & 8) != 0) {
            JCSystem.beginTransaction();
            requests++;
        }
        return limit;
    }

    public void suspendOperation(byte unit, short count) {
        try {
            EnvelopeHandlerSystem.getTheHandler();
            return;
        } catch (ToolkitException e) {
            if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE) return;
        }
        if (!JCSystem.isAppletActive(JCSystem.getAID()) || count < 0) return;
        accepted = Util.makeShort(unit, (byte)count);
        operations++;
        state[0] = 42;
        if ((mode & 2) != 0) SuspendException.throwIt((short)7);
    }

    public void resumeIndication() {
        if (!JCSystem.isAppletActive(JCSystem.getAID()) || state[0] != 42) return;
        try {
            ProactiveResponseHandlerSystem.getTheHandler();
            return;
        } catch (ToolkitException e) {
            if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE) return;
        }
        try {
            EnvelopeResponseHandlerSystem.getTheHandler();
            return;
        } catch (ToolkitException e) {
            if (e.getReason() != ToolkitException.HANDLER_NOT_AVAILABLE) return;
        }
        resumes++;
        state[0]++;
        if ((mode & 4) != 0) ISOException.throwIt((short)0x9300);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
            case 0x40:
                b[0] = requests;
                b[1] = operations;
                b[2] = resumes;
                b[3] = state[0];
                Util.setShort(b, (short)4, minimum);
                Util.setShort(b, (short)6, maximum);
                Util.setShort(b, (short)8, accepted);
                apdu.setOutgoingAndSend((short)0, (short)10);
                return;
            case 0x41:
                limit = Util.getShort(b, (short)2);
                return;
            case 0x42:
                mode = b[2];
                return;
            case 0x43:
                short end = SuspendUtil.timeToSeconds(b[2], (short)(b[3] & 255), b, (short)5);
                apdu.setOutgoingAndSend((short)5, (short)(end - 5));
                return;
            case 0x44:
                short len = apdu.setIncomingAndReceive();
                Util.setShort(b, (short)0, SuspendUtil.secondsToTime(b, (short)5, len));
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x45:
                b[0] = SuspendUtil.timeCompare(TIME_UNIT_SECONDS, (short)(b[2] & 255),
                    b[3], TIME_UNIT_MINUTES, (short)1) ? (byte)1 : (byte)0;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x46:
                SuspendException e = new SuspendException((short)8);
                e.setReason((short)(e.getReason() + 1));
                throw e;
            default:
                ISOException.throwIt((short)0x6d00);
            }
        } catch (SuspendException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
