package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.OwnerPINBuilder;
import javacard.framework.SystemException;
import javacard.framework.OwnerPINx;
import javacard.framework.OwnerPINxWithPredecrement;
import javacard.framework.PIN;
import javacard.framework.PINException;

public final class PinApplet extends Applet {
    private OwnerPIN owner;
    private OwnerPINx extended;
    private OwnerPINxWithPredecrement pre;

    private PinApplet() {
        extended = (OwnerPINx)OwnerPINBuilder.buildOwnerPIN((byte)3, (byte)4, OwnerPINBuilder.OWNER_PIN_X);
        pre = (OwnerPINxWithPredecrement)OwnerPINBuilder.buildOwnerPIN((byte)2, (byte)4, OwnerPINBuilder.OWNER_PIN_X_WITH_PREDECREMENT);
        owner = (OwnerPIN)OwnerPINBuilder.buildOwnerPIN((byte)3, (byte)4, OwnerPINBuilder.OWNER_PIN);
    }

    public static void install(byte[] params, short offset, byte length) {
        new PinApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] data = command.getBuffer();
        byte ins = data[ISO7816.OFFSET_INS];
        PIN pin = owner;
        byte len;
        short offset;
        try {
            switch (ins) {
                case 0x40:
                case 0x41:
                    len = (byte)command.setIncomingAndReceive();
                    offset = command.getOffsetCdata();
                    if (ins == 0x41) JCSystem.beginTransaction();
                    owner.update(data, offset, len);
                    if (ins == 0x41) JCSystem.abortTransaction();
                    return;
                case 0x42:
                case 0x43:
                    len = (byte)command.setIncomingAndReceive();
                    offset = command.getOffsetCdata();
                    if (ins == 0x43) JCSystem.beginTransaction();
                    boolean valid = pin.check(data, offset, len);
                    if (ins == 0x43) JCSystem.abortTransaction();
                    data[0] = (byte)(valid ? 1 : 0);
                    command.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x44:
                    data[0] = pin.getTriesRemaining();
                    data[1] = (byte)(pin.isValidated() ? 1 : 0);
                    command.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x45:
                    pin.reset();
                    return;
                case 0x46:
                    JCSystem.beginTransaction();
                    owner.resetAndUnblock();
                    JCSystem.abortTransaction();
                    return;
                case 0x47:
                    owner.check(data, (short)-1, (byte)1);
                    return;
                case 0x48:
                    owner.check(null, (short)0, (byte)1);
                    return;
                case 0x49:
                    try {
                        PIN created = OwnerPINBuilder.buildOwnerPIN(data[ISO7816.OFFSET_P1], (byte)4, data[ISO7816.OFFSET_P2]);
                        data[0] = created.getTriesRemaining();
                        command.setOutgoingAndSend((short)0, (short)1);
                    } catch (SystemException failure) {
                        ISOException.throwIt((short)(0x6f00 | failure.getReason()));
                    }
                    return;
                case 0x4a:
                    extended.setTryLimit(data[ISO7816.OFFSET_P1]);
                    extended.setTriesRemaining(data[ISO7816.OFFSET_P2]);
                    return;
                case 0x4b:
                    JCSystem.beginTransaction();
                    extended.setTryLimit((byte)7);
                    extended.setTriesRemaining((byte)5);
                    JCSystem.abortTransaction();
                    data[0] = extended.getTryLimit();
                    data[1] = extended.getTriesRemaining();
                    command.setOutgoingAndSend((short)0, (short)2);
                    return;
                case 0x4c:
                    pre.setTryLimit((byte)2);
                    pre.setTriesRemaining(data[ISO7816.OFFSET_P1]);
                    return;
                case 0x4d:
                    data[0] = pre.decrementTriesRemaining();
                    command.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x4e:
                    len = (byte)command.setIncomingAndReceive();
                    offset = command.getOffsetCdata();
                    data[0] = (byte)(pre.check(data, offset, len) ? 1 : 0);
                    data[1] = pre.getTriesRemaining();
                    command.setOutgoingAndSend((short)0, (short)2);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (PINException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        } catch (NullPointerException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }
}
