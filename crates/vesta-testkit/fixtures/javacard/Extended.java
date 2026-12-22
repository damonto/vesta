package vesta.demo;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.JCSystem;
import javacard.framework.Applet;
import javacard.framework.CardException;
import javacard.framework.CardRuntimeException;
import javacard.framework.PINException;
import javacard.framework.UserException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;

public final class Extended extends Applet implements ExtendedLength {
    private AID savedAid;

    public static void install(byte[] parameters, short offset, byte length) {
        if (JCSystem.getAID() != null) ISOException.throwIt((short)0x6f01);
        new Extended().register(parameters, (short)(offset + 1), parameters[offset]);
        if (!JCSystem.isAppletActive(JCSystem.getAID())) ISOException.throwIt((short)0x6f02);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x30:
            receive(command, buffer);
            return;
        case 0x31:
            send(command, buffer);
            return;
        case 0x32:
            short expected = command.setOutgoing();
            command.setOutgoingLength((short)2);
            Util.setShort(buffer, (short)0, expected);
            command.sendBytes((short)0, (short)2);
            return;
        case 0x33:
            Object candidate = this;
            if (buffer[2] == 1 || buffer[2] == 3) candidate = command;
            if (buffer[2] == 2) candidate = null;
            byte result = 0;
            try {
                if (candidate instanceof ExtendedLength || buffer[2] >= 2) {
                    ExtendedLength marker = identity((ExtendedLength) candidate);
                    if (marker == identity(this)) result = 1;
                }
            } catch (ClassCastException expectedFailure) {
                result = 2;
            }
            buffer[0] = result;
            command.setOutgoingAndSend((short)0, (short)1);
            return;
        case 0x36:
            reportAid(command, buffer);
            return;
        case 0x35:
            reportEquality(command, buffer);
            return;
        case 0x34:
            reportException(command, buffer);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void reportAid(APDU command, byte[] buffer) {
        AID own = JCSystem.getAID();
        byte mode = buffer[ISO7816.OFFSET_P1];
        byte length = 1;
        switch (mode) {
        case 0:
            length = own.getBytes(buffer, (short)0);
            break;
        case 1:
            length = own.getPartialBytes((short)4, buffer, (short)0, (byte)0);
            break;
        case 2:
            byte count = own.getBytes(buffer, (short)5);
            AID exact = JCSystem.lookupAID(buffer, (short)5, count);
            if (exact != own || !own.equals(exact) || !own.equals(buffer, (short)5, count)
                    || !own.partialEquals(buffer, (short)5, (byte)5)
                    || own.equals(buffer, (short)5, (byte)5)
                    || own.equals(null, (short)0, (byte)0)
                    || own.partialEquals(null, (short)0, (byte)0)
                    || own.RIDEquals(null) || JCSystem.getPreviousContextAID() != null
                    || JCSystem.lookupAID(buffer, (short)5, (byte)5) != null) {
                ISOException.throwIt((short)0x6f03);
            }
            buffer[0] = 1;
            break;
        case 3:
            byte received = (byte)command.setIncomingAndReceive();
            AID peer = JCSystem.lookupAID(buffer, command.getOffsetCdata(), received);
            if (peer == null || peer.equals(own) || !peer.RIDEquals(own)) {
                ISOException.throwIt((short)0x6a88);
            }
            savedAid = peer;
            buffer[0] = 1;
            break;
        case 4:
            if (savedAid == null) ISOException.throwIt((short)0x6a88);
            length = savedAid.getBytes(buffer, (short)0);
            break;
        case 5:
            try {
                own.getPartialBytes((short)-1, buffer, (short)0, (byte)1);
                ISOException.throwIt((short)0x6f04);
            } catch (ArrayIndexOutOfBoundsException expected) {
                buffer[0] = 1;
            }
            break;
        case 7:
            byte size = (byte)command.setIncomingAndReceive();
            AID candidate = JCSystem.lookupAID(buffer, command.getOffsetCdata(), size);
            buffer[0] = (byte)(JCSystem.isAppletActive(candidate) ? 1 : 0);
            break;
        case 6:
            try {
                JCSystem.lookupAID(null, (short)0, (byte)0);
                ISOException.throwIt((short)0x6f05);
            } catch (NullPointerException expected) {
                buffer[0] = 1;
            }
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        command.setOutgoingAndSend((short)0, length);
    }

    public boolean equals(Object other) {
        return super.equals(other) || other instanceof APDU;
    }

    private static boolean equalObjects(Object left, Object right) {
        return left.equals(right);
    }

    private void reportEquality(APDU command, byte[] buffer) {
        byte mode = buffer[2];
        Object left = this;
        Object right = command;
        if (mode == 1) right = this;
        if (mode == 2) right = buffer;
        if (mode == 3) left = command;
        if (mode == 4) left = buffer;
        if (mode == 5) { left = buffer; right = buffer; }
        if (mode == 6) { left = new byte[1]; right = new byte[1]; }
        if (mode == 7) left = null;
        if (mode == 8) right = null;
        try {
            buffer[0] = (byte)(equalObjects(left, right) ? 1 : 0);
        } catch (NullPointerException expected) {
            buffer[0] = 2;
        }
        command.setOutgoingAndSend((short)0, (short)1);
    }

    private static void reportException(APDU command, byte[] buffer) {
        short reason = Util.getShort(buffer, (short)2);
        try {
            if (buffer[2] == 0) UserException.throwIt(reason);
            if (buffer[2] == 1) CardException.throwIt(reason);
            PINException.throwIt(reason);
        } catch (CardException checked) {
            buffer[0] = (byte)(checked instanceof UserException ? 1 : 2);
            checked.setReason((short)(checked.getReason() + 1));
            Util.setShort(buffer, (short)1, checked.getReason());
        } catch (CardRuntimeException unchecked) {
            buffer[0] = 3;
            Util.setShort(buffer, (short)1, unchecked.getReason());
        }
        command.setOutgoingAndSend((short)0, (short)3);
    }

    private static ExtendedLength identity(ExtendedLength marker) {
        return marker;
    }

    private static void receive(APDU command, byte[] buffer) {
        boolean sumBytes = buffer[ISO7816.OFFSET_P1] == 0;
        short count = command.setIncomingAndReceive();
        short total = command.getIncomingLength();
        short firstOffset = command.getOffsetCdata();
        if (firstOffset == 7 &&
                (buffer[4] != 0 || Util.getShort(buffer, (short)5) != total)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        byte firstState = command.getCurrentState();
        short offset = firstOffset;
        short seen = 0;
        short sum = 0;
        while (count != 0) {
            if (sumBytes) {
                for (short i = 0; i < count; i++) {
                    sum += (short)(buffer[(short)(offset + i)] & 0xff);
                }
            }
            seen += count;
            offset = 1;
            count = command.receiveBytes(offset);
        }
        if (seen != total) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        Util.setShort(buffer, (short)0, total);
        buffer[2] = (byte)firstOffset;
        Util.setShort(buffer, (short)3, sum);
        buffer[5] = firstState;
        buffer[6] = command.getCurrentState();
        command.setOutgoingAndSend((short)0, (short)7);
    }

    private static void send(APDU command, byte[] buffer) {
        short remaining = command.setOutgoing();
        command.setOutgoingLength(remaining);
        byte block = 0;
        while (remaining > 0) {
            short size = remaining < 128 ? remaining : (short)128;
            Util.arrayFillNonAtomic(buffer, (short)0, size, block);
            command.sendBytes((short)0, size);
            remaining -= size;
            block++;
        }
    }
}
