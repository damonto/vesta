package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

public final class BooleanArray extends Applet {
    private boolean[] flags;
    private boolean[] alias;
    private boolean[] onReset;
    private boolean[] onDeselect;

    private BooleanArray() {
        flags = new boolean[2];
        alias = flags;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new BooleanArray().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    private static boolean[] checked(Object array) {
        return (boolean[])array;
    }

    private static void checkType(Object array) {
        if (!(array instanceof boolean[]) || array instanceof byte[] || array instanceof short[])
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                onReset = JCSystem.makeTransientBooleanArray((short)1, JCSystem.CLEAR_ON_RESET);
                onDeselect = JCSystem.makeTransientBooleanArray((short)1, JCSystem.CLEAR_ON_DESELECT);
                return;
            case 0x41:
                JCSystem.beginTransaction();
                alias[0] = true;
                onReset[0] = true;
                onDeselect[0] = true;
                alias = null;
                JCSystem.abortTransaction();
                return;
            case 0x42:
                JCSystem.beginTransaction();
                alias[1] = true;
                JCSystem.commitTransaction();
                return;
            case 0x43:
                if (checked(flags) != alias) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                buffer[0] = (byte)flags.length;
                buffer[1] = (byte)(flags[0] ? 1 : 0);
                buffer[2] = (byte)(flags[1] ? 1 : 0);
                buffer[3] = (byte)(onReset[0] ? 1 : 0);
                buffer[4] = (byte)(onDeselect[0] ? 1 : 0);
                buffer[5] = JCSystem.isTransient(onReset);
                buffer[6] = JCSystem.isTransient(onDeselect);
                command.setOutgoingAndSend((short)0, (short)7);
                return;
            case 0x44:
                checkType(flags);
                checkType(onReset);
                if (checked(null) != null) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                try {
                    checked(buffer);
                } catch (ClassCastException expected) {
                    return;
                }
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
