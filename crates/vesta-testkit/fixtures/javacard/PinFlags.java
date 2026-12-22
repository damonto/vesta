package vesta.demo;

import javacard.framework.*;
import javacardx.security.SensitiveResult;

public final class PinFlags extends Applet {
    private final CustomPin pin;
    private final OwnerPIN owner;
    private final PIN iface;

    private PinFlags(byte[] params, short offset) {
        pin = new CustomPin();
        owner = pin;
        iface = pin;
        register(params, (short)(offset + 1), params[offset]);
    }

    public static void install(byte[] params, short offset, byte length) {
        new PinFlags(params, offset);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        if (data[1] == 1) pin.setFlag(data[2] != 0);
        if (data[1] == 2) iface.check(data, (short)0, (byte)1);
        if (data[1] == 3) iface.reset();
        if (data[1] == 4) {
            owner.update(data, (short)2, (byte)1);
            iface.check(data, (short)2, (byte)1);
        }
        if (data[1] == 5) {
            try {
                iface.check(null, (short)0, (byte)1);
                ISOException.throwIt((short)0x6f11);
            } catch (NullPointerException expected) {}
        }
        boolean value = pin.flag();
        boolean checked = owner.isValidated();
        if (checked) SensitiveResult.assertTrue();
        else SensitiveResult.assertFalse();
        data[0] = value ? (byte)1 : (byte)0;
        data[1] = owner.isValidated() ? (byte)1 : (byte)0;
        data[2] = iface.getTriesRemaining();
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}

final class CustomPin extends OwnerPIN {
    private final boolean[] state;

    CustomPin() {
        super((byte)3, (byte)4);
        state = JCSystem.makeTransientBooleanArray((short)1, JCSystem.CLEAR_ON_RESET);
    }
    protected boolean getValidatedFlag() {
        // The superclass and subclass deliberately use different storage.
        if (super.getValidatedFlag()) ISOException.throwIt((short)0x6f10);
        return state[0];
    }
    protected void setValidatedFlag(boolean value) {
        super.setValidatedFlag(false);
        state[0] = value;
    }
    boolean flag() {
        return getValidatedFlag();
    }
    void setFlag(boolean value) {
        setValidatedFlag(value);
    }
}
