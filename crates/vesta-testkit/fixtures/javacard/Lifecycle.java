package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

public final class Lifecycle extends Applet {
    private final byte installProtocol = APDU.getProtocol();
    private byte count;
    private byte channel;
    private byte cleanups;
    private byte assigned;

    public static void install(byte[] parameters, short offset, byte length) {
        try {
            APDU.getCurrentAPDU();
        } catch (SecurityException expected) {
            new Lifecycle().register(parameters, (short)(offset + 1), parameters[offset]);
        }
    }

    public boolean select() {
        try {
            APDU.getCurrentAPDUBuffer();
            return false;
        } catch (SecurityException expected) {
            return super.select();
        }
    }

    public void deselect() {
        super.deselect();
        if (selectingApplet()) ISOException.throwIt((short)0x6f01);
        count++;
        channel = APDU.getCLAChannel();
        assigned = JCSystem.getAssignedChannel();
        JCSystem.beginTransaction();
        count += 32;
        ISOException.throwIt((short)0x6f02);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[1] == 0x1B) {
            Util.setShort(buffer, (short)0, JCSystem.getVersion());
            command.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[1] == 0x1A) {
            command.setOutgoing();
            command.setOutgoingLength((short)2);
            buffer[0] = command.getCurrentState();
            if (buffer[2] == 0) command.sendBytes((short)0, (short)0);
            else command.sendBytesLong(buffer, (short)0, (short)0);
            buffer[1] = command.getCurrentState();
            command.sendBytes((short)0, (short)2);
            return;
        }
        if (buffer[1] == 0x19) {
            command.setOutgoingAndSend((short)0, (short)5);
            return;
        }
        if (buffer[1] == 0x18) {
            if (buffer[2] == 0) command.setOutgoing();
            else command.setOutgoingNoChaining();
            command.setOutgoingLength((short)3);
            buffer[0] = 0x55;
            command.sendBytes((short)0, (short)1);
            ISOException.throwIt((short)0x6281);
        }
        if (buffer[1] == 0x17) {
            buffer[0] = installProtocol;
            command.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (buffer[1] == 0x16) {
            APDU.waitExtension();
            try {
                short expected = command.setOutgoingNoChaining();
                short length = 2;
                if (buffer[2] == 1) APDU.waitExtension();
                if (buffer[2] == 2) length = 253;
                command.setOutgoingLength(length);
                Util.setShort(buffer, (short)0, expected);
                command.sendBytes((short)0, length);
            } catch (APDUException e) {
                ISOException.throwIt((short)(0x6a00 | e.getReason()));
            }
            return;
        }
        if (buffer[1] == 0x15) {
            buffer[0] = APDU.getProtocol();
            Util.setShort(buffer, (short)1, APDU.getInBlockSize());
            Util.setShort(buffer, (short)3, APDU.getOutBlockSize());
            buffer[5] = command.getNAD();
            command.setOutgoingAndSend((short)0, (short)6);
            return;
        }
        if (buffer[1] == 0x14) {
            byte value = buffer[2];
            short end = Util.arrayFill(buffer, (short)1, (short)3, value);
            buffer[0] = (byte)end;
            command.setOutgoingAndSend((short)0, end);
            return;
        }
        if (buffer[1] == 0x13) {
            buffer[0] = channel;
            buffer[1] = assigned;
            buffer[2] = JCSystem.getAssignedChannel();
            command.setOutgoingAndSend((short)0, (short)3);
            return;
        }
        if (buffer[1] == 0x11) {
            try {
                if (buffer[2] != 0) ISOException.throwIt((short)0x6a80);
            } finally {
                cleanups++;
            }
        }
        if (buffer[1] == 0x11 || buffer[1] == 0x12) {
            buffer[0] = cleanups;
            command.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        buffer[0] = count;
        buffer[1] = channel;
        command.setOutgoingAndSend((short)0, (short)2);
    }
}
