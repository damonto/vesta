package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.MultiSelectable;
import javacardx.apdu.ExtendedLength;

public final class Multi extends Applet implements MultiSelectable, ExtendedLength {
    private byte selected;
    private byte deselected;
    private byte origin;
    private byte assigned;
    private byte forwarded;
    private byte reject;
    private boolean reselectedAtSelect;
    private boolean reselectedAtDeselect;
    private boolean reselectedAtProcess;
    private byte[] scratch;

    public static void install(byte[] parameters, short offset, byte length) {
        new Multi().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    private boolean recordSelection(byte kind) {
        reselectedAtSelect = reSelectingApplet();
        selected = kind;
        origin = APDU.getCLAChannel();
        assigned = JCSystem.getAssignedChannel();
        forwarded = 0;
        return reject == 0;
    }

    public boolean select() {
        return recordSelection((byte)1);
    }

    public boolean select(boolean alreadyActive) {
        return recordSelection((byte)(alreadyActive ? 3 : 2));
    }

    public void deselect() {
        reselectedAtDeselect = reSelectingApplet();
        deselected = 1;
    }

    public void deselect(boolean stillActive) {
        reselectedAtDeselect = reSelectingApplet();
        deselected = (byte)(stillActive ? 3 : 2);
    }

    public void process(APDU command) {
        if (selectingApplet()) {
            reselectedAtProcess = reSelectingApplet();
            forwarded = 1;
            if (command.getBuffer()[ISO7816.OFFSET_P2] == 0) {
                if (scratch == null)
                    scratch = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
                scratch[0] = 0x55;
                ISOException.throwIt((short)0x6281);
            }
            return;
        }
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x10:
                buffer[0] = selected;
                buffer[1] = deselected;
                buffer[2] = origin;
                buffer[3] = assigned;
                buffer[4] = forwarded;
                buffer[5] = scratch == null ? 0 : scratch[0];
                command.setOutgoingAndSend((short)0, (short)6);
                return;
            case 0x11:
                if (scratch == null)
                    scratch = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
                scratch[0] = buffer[ISO7816.OFFSET_P1];
                return;
            case 0x12:
                reject = buffer[ISO7816.OFFSET_P1];
                return;
            case 0x13:
                Object candidate = buffer[2] == 0 ? (Object)this : command;
                buffer[0] = (byte)(candidate instanceof MultiSelectable ? 1 : 0);
                command.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x15:
                buffer[0] = (byte)(reselectedAtDeselect ? 1 : 0);
                buffer[1] = (byte)(reselectedAtSelect ? 1 : 0);
                buffer[2] = (byte)(reselectedAtProcess ? 1 : 0);
                buffer[3] = (byte)(reSelectingApplet() ? 1 : 0);
                command.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x14:
                MultiSelectable target = buffer[3] == 0 ? this : null;
                try {
                    if (buffer[2] == 0) {
                        buffer[0] = (byte)(target.select(false) ? 1 : 0);
                    } else {
                        target.deselect(true);
                        buffer[0] = deselected;
                    }
                } catch (NullPointerException expected) {
                    buffer[0] = 4;
                }
                command.setOutgoingAndSend((short)0, (short)1);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
