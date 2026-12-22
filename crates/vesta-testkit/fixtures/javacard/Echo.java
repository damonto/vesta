package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.TransactionException;
import javacard.framework.Util;

public final class Echo extends Applet {
    private short saved;
    private byte counter;
    private boolean active;

    public static void install(byte[] parameters, short offset, byte length) {
        if (length < 0 || offset < 0 || (short)(offset + length) > parameters.length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        new Echo(parameters, offset, parameters, (short)9);
    }

    public boolean select() {
        if (saved == -2) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (saved == -3) {
            JCSystem.beginTransaction();
            saved = 0;
        }
        return super.select() && selectingApplet() && saved != -1;
    }

    private static void requireZero(byte value) {
        try {
            if (value == 3) CardRuntimeException.throwIt((short)0x4321);
            if (value != 0) ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        } catch (ISOException failure) {
            if (value >= 2) failure.setReason(ISO7816.SW_WRONG_LENGTH);
            throw failure;
        }
    }

    private static short sumDown(short n) {
        if (n <= 0) {
            return 0;
        }
        return (short)(n + sumDown((short)(n - 1)));
    }

    private static byte[] writeSum(APDU command, byte[] buffer, Echo instance) {
        if (command.getBuffer() != buffer || instance == null) {
            return null;
        }
        short sum = sumDown(buffer[ISO7816.OFFSET_P1]);
        Util.setShort(buffer, (short)0, sum);
        return buffer;
    }

    private static Applet asApplet(Applet value) {
        return value;
    }

    private Object chooseObject(APDU command, byte mode) {
        if (mode == 0) return null;
        if (mode == 1) return command;
        if (mode == 2) return command.getBuffer();
        return asApplet(this);
    }

    private static void checkArray(APDU apdu, byte[] buffer) {
        byte operation = buffer[ISO7816.OFFSET_P1];
        byte boundary = buffer[ISO7816.OFFSET_P2];
        short last = (short)(buffer.length - 1);
        buffer[last] = 0x31;
        short index = boundary == 0 ? last : boundary == 1 ? (short)buffer.length : (short)-1;
        byte[] array = boundary == 3 ? null : buffer;
        byte result;
        try {
            if (operation == 0) {
                result = array[index];
            } else if (operation == 1) {
                array[index] = 0x62;
                result = 1;
            } else {
                result = (byte)array.length;
            }
        } catch (IndexOutOfBoundsException failure) {
            result = failure instanceof ArrayIndexOutOfBoundsException ? (byte)0x41 : (byte)0;
        } catch (NullPointerException failure) {
            result = 0x42;
        }
        buffer[0] = result;
        buffer[1] = buffer[last];
        apdu.setOutgoingAndSend((short)0, (short)2);
    }

    private static void checkApduError(APDU apdu, byte[] buffer) {
        byte operation = buffer[ISO7816.OFFSET_P1];
        short reason;
        apdu.setOutgoing();
        try {
            if (operation == 0) apdu.setOutgoing();
            else if (operation == 1) apdu.setOutgoingLength((short)257);
            else if (operation == 2) {
                apdu.setOutgoingLength((short)2);
                apdu.sendBytes((short)-1, (short)1);
            } else {
                APDU missing = null;
                missing.getBuffer();
            }
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
            return;
        } catch (APDUException failure) {
            reason = failure.getReason();
        } catch (NullPointerException failure) {
            reason = (short)0x7e;
        }
        Util.setShort(buffer, (short)0, reason);
        if (operation != 2) apdu.setOutgoingLength((short)2);
        apdu.sendBytes((short)0, (short)2);
    }

    private void checkTransaction(APDU apdu, byte[] buffer) {
        byte operation = buffer[ISO7816.OFFSET_P1];
        short original = saved;
        if (operation == 0) {
            JCSystem.beginTransaction();
            saved = (short)(saved + 1);
        }
        try {
            if (operation == 0) JCSystem.beginTransaction();
            else if (operation == 1) JCSystem.commitTransaction();
            else JCSystem.abortTransaction();
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        } catch (TransactionException failure) {
            Util.setShort(buffer, (short)0, failure.getReason());
            buffer[2] = JCSystem.getTransactionDepth();
        }
        if (operation == 0) {
            if (saved != (short)(original + 1)) ISOException.throwIt(ISO7816.SW_UNKNOWN);
            JCSystem.abortTransaction();
            if (saved != original) ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
        JCSystem.beginTransaction();
        JCSystem.commitTransaction();
        buffer[3] = JCSystem.getTransactionDepth();
        apdu.setOutgoingAndSend((short)0, (short)4);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        if (APDU.getCurrentAPDU() != apdu || APDU.getCurrentAPDUBuffer() != apdu.getBuffer()) {
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
        byte[] buffer = APDU.getCurrentAPDUBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x55) {
            checkApduError(apdu, buffer);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x54) {
            checkTransaction(apdu, buffer);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x53) {
            checkArray(apdu, buffer);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x52) {
            short divisor = buffer[ISO7816.OFFSET_P1];
            short result;
            try {
                result = buffer[ISO7816.OFFSET_P2] == 0 ? (short)(17 / divisor) : (short)(17 % divisor);
            } catch (ArithmeticException failure) {
                result = (short)0x5152;
            }
            Util.setShort(buffer, (short)0, result);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x51) {
            short result = (short)0x1234;
            try {
                requireZero(buffer[ISO7816.OFFSET_P1]);
            } catch (CardRuntimeException failure) {
                if (buffer[ISO7816.OFFSET_P2] == 1) throw failure;
                result = failure.getReason();
            }
            Util.setShort(buffer, (short)0, result);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x50) {
            Object obj = chooseObject(apdu, buffer[ISO7816.OFFSET_P1]);
            if (buffer[ISO7816.OFFSET_P2] == 5) {
                try {
                    buffer[0] = (APDU)obj == apdu ? (byte)1 : (byte)0;
                } catch (ClassCastException failure) {
                    buffer[0] = (byte)0x7e;
                }
            } else if (buffer[ISO7816.OFFSET_P2] == 4) {
                buffer[ISO7816.OFFSET_P2] = 2;
                asApplet(this).process(apdu);
                return;
            } else if (buffer[ISO7816.OFFSET_P2] == 3) {
                buffer[0] = asApplet((Applet)obj).select() ? (byte)1 : (byte)0;
            } else if (buffer[ISO7816.OFFSET_P2] == 2) {
                buffer[0] = obj instanceof Applet && asApplet((Applet)obj) == this ? (byte)1 : (byte)0;
            } else if (buffer[ISO7816.OFFSET_P2] == 1) {
                buffer[0] = ((APDU)obj).getBuffer()[ISO7816.OFFSET_INS];
            } else if (obj instanceof APDU) {
                buffer[0] = 1;
            } else if (obj instanceof byte[]) {
                buffer[0] = ((byte[])obj)[ISO7816.OFFSET_P1];
            } else if (obj instanceof Echo) {
                buffer[0] = 3;
            } else {
                buffer[0] = 0;
            }
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4F) {
            if (buffer[ISO7816.OFFSET_P2] == 1) {
                counter = buffer[ISO7816.OFFSET_P1];
                active = counter < 0;
            }
            Util.setShort(buffer, (short)0, counter);
            buffer[2] = active ? (byte)1 : (byte)0;
            apdu.setOutgoingAndSend((short)0, (short)3);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4E) {
            Echo instance = buffer[ISO7816.OFFSET_P2] == 0 ? this : null;
            if (writeSum(apdu, buffer, instance) != buffer) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x46) {
            short received = apdu.setIncomingAndReceive();
            apdu.setOutgoingAndSend(ISO7816.OFFSET_CDATA, received);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x48) {
            apdu.setIncomingAndReceive();
            short length = apdu.getIncomingLength();
            short offset = apdu.getOffsetCdata();
            apdu.setOutgoing();
            apdu.setOutgoingLength((short)(length + 1));
            apdu.sendBytes(ISO7816.OFFSET_P1, (short)1);
            apdu.sendBytesLong(buffer, offset, length);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x44) {
            Echo target = buffer[ISO7816.OFFSET_P2] == 0 ? this : null;
            target.update(buffer[ISO7816.OFFSET_P1]);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x45) {
            buffer[0] = (byte)saved;
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x47) {
            JCSystem.beginTransaction();
            saved = buffer[ISO7816.OFFSET_P1];
            if (buffer[ISO7816.OFFSET_P2] == 1) {
                JCSystem.commitTransaction();
            } else if (buffer[ISO7816.OFFSET_P2] == 2) {
                JCSystem.abortTransaction();
            } else if (buffer[ISO7816.OFFSET_P2] == 3) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            buffer[0] = JCSystem.getTransactionDepth();
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4D) {
            byte mode = buffer[ISO7816.OFFSET_P1];
            if (mode == 1) {
                apdu.receiveBytes((short)0);
            }
            byte initial = apdu.getCurrentState();
            apdu.setIncomingAndReceive();
            byte incoming = apdu.getCurrentState();
            short remaining = apdu.receiveBytes((short)10);
            if (mode == 2) {
                apdu.receiveBytes((short)-1);
            }
            apdu.setOutgoing();
            if (mode == 3) {
                apdu.receiveBytes((short)0);
            }
            buffer[0] = initial;
            buffer[1] = incoming;
            buffer[2] = (byte)remaining;
            buffer[3] = apdu.getCurrentState();
            apdu.setOutgoingLength((short)6);
            buffer[4] = apdu.getCurrentState();
            apdu.sendBytes((short)0, (short)5);
            buffer[5] = apdu.getCurrentState();
            apdu.sendBytes((short)5, (short)1);
            if (apdu.getCurrentState() != APDU.STATE_FULL_OUTGOING) {
                ISOException.throwIt(ISO7816.SW_UNKNOWN);
            }
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4C) {
            byte previous = buffer[ISO7816.OFFSET_P1]++;
            buffer[ISO7816.OFFSET_P2] = previous;
            apdu.setOutgoingAndSend(ISO7816.OFFSET_P1, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4B) {
            Util.setShort(buffer, (short)0, (short)buffer.length);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x4A) {
            short length = apdu.setIncomingAndReceive();
            if (length != 4) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            short pair = Util.makeShort(buffer[5], buffer[6]);
            short other = Util.getShort(buffer, (short)7);
            short end = Util.setShort(buffer, (short)0, other);
            end = Util.setShort(buffer, end, pair);
            byte comparison = Util.arrayCompare(buffer, (short)0, buffer, (short)2, (short)2);
            end = Util.arrayCopy(buffer, (short)0, buffer, (short)1, end);
            end = Util.arrayCopyNonAtomic(buffer, (short)1, buffer, end, (short)2);
            end = Util.arrayFillNonAtomic(buffer, end, (short)1, comparison);
            apdu.setOutgoingAndSend((short)0, end);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x49) {
            if (apdu.setIncomingAndReceive() != 4) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            short x = (short)((buffer[5] << 8) | (buffer[6] & 255));
            short y = (short)((buffer[7] << 8) | (buffer[8] & 255));
            switch (buffer[ISO7816.OFFSET_P1]) {
                case 0: x *= y; break;
                case 1: x /= y; break;
                case 2: x %= y; break;
                case 3: x = (short)-x; break;
                case 4: x <<= y; break;
                case 5: x >>= y; break;
                case 6: x >>>= y; break;
                case 7: x ^= y; break;
                default:
                    switch (buffer[ISO7816.OFFSET_P1]) {
                        case 16: x++; break;
                        case 96: x += 512; break;
                        default: ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                    }
            }
            buffer[0] = (byte)(x >> 8);
            buffer[1] = (byte)x;
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] != 0x42) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        buffer[0] = (byte)(buffer[ISO7816.OFFSET_P1] + buffer[ISO7816.OFFSET_P2]);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
    public void update(short value) {
        if (value != savedValue()) {
            save(value);
        }
    }

    short savedValue() {
        return saved;
    }

    private void save(short value) {
        saved = value;
    }

    private Echo(byte[] parameters, short offset, Object source, short initialValue) {
        if (source != parameters) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        saved = initialValue;
        register(parameters, (short)(offset + 1), parameters[offset]);
    }

}
