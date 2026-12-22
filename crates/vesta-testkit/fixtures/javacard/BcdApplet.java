package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.AID;
import javacard.framework.SensitiveArrays;
import javacardx.security.SensitiveResult;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacardx.framework.math.BCDUtil;
import javacardx.framework.math.BigNumber;
import javacardx.framework.math.ParityBit;

public final class BcdApplet extends Applet {
    private final BigNumber amount = new BigNumber((short)8);
    private final BigNumber other = new BigNumber((short)2);
    private byte[] stored = new byte[2];

    public static void install(byte[] params, short offset, byte length) {
        new BcdApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        short start = ISO7816.OFFSET_CDATA;
        byte operation = buffer[ISO7816.OFFSET_INS];
        short length = command.setIncomingAndReceive();
        try {
            switch (operation) {
                case 0x10:
                    length = BCDUtil.convertToBCD(buffer, start, length, buffer, start);
                    break;
                case 0x11:
                    length = BCDUtil.convertToHex(buffer, start, length, buffer, start);
                    break;
                case 0x12:
                    buffer[start] = (byte)(BCDUtil.isBCDFormat(buffer, start, length) ? 1 : 0);
                    length = 1;
                    break;
                case 0x13:
                    buffer[start] = (byte)BCDUtil.getMaxBytesSupported();
                    length = 1;
                    break;
                case 0x14:
                    BCDUtil.convertToBCD(buffer, start, length, buffer, (short)-1);
                    break;
                case 0x15:
                case 0x16:
                    ParityBit.set(buffer, start, length, operation == 0x16);
                    break;
                case 0x17:
                    ParityBit.set(buffer, (short)buffer.length, (short)1, true);
                    break;
                case 0x18:
                    ParityBit.set(null, start, length, false);
                    break;
                case 0x19:
                    ParityBit.set(buffer, (short)buffer.length, (short)0, true);
                    break;
                case 0x1a:
                    if (length != stored.length) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    Util.arrayCopy(buffer, start, stored, (short)0, length);
                    return;
                case 0x1b:
                case 0x1c:
                    JCSystem.beginTransaction();
                    ParityBit.set(stored, (short)0, (short)stored.length, false);
                    if (operation == 0x1b) JCSystem.abortTransaction();
                    else JCSystem.commitTransaction();
                    return;
                case 0x1d:
                    length = (short)stored.length;
                    Util.arrayCopy(stored, (short)0, buffer, start, length);
                    break;
                case 0x20:
                    amount.init(buffer, start, length, buffer[3]);
                    return;
                case 0x21:
                    amount.setMaximum(buffer, start, length, buffer[3]);
                    return;
                case 0x22:
                    amount.add(buffer, start, length, buffer[3]);
                    return;
                case 0x23:
                    amount.subtract(buffer, start, length, buffer[3]);
                    return;
                case 0x24:
                    amount.multiply(buffer, start, length, buffer[3]);
                    return;
                case 0x25:
                    length = (short)(buffer[2] & 0xff);
                    amount.toBytes(buffer, start, length, buffer[3]);
                    break;
                case 0x26:
                    buffer[start] = amount.compareTo(buffer, start, length, buffer[3]);
                    length = 1;
                    break;
                case 0x27:
                    other.init(buffer, start, length, buffer[3]);
                    buffer[start] = amount.compareTo(other);
                    length = 1;
                    break;
                case 0x28:
                    buffer[start] = (byte)amount.getByteLength(buffer[3]);
                    buffer[(short)(start + 1)] = (byte)BigNumber.getMaxBytesSupported();
                    length = 2;
                    break;
                case 0x29:
                    JCSystem.beginTransaction();
                    amount.reset();
                    amount.setMaximum(buffer, start, length, buffer[3]);
                    JCSystem.abortTransaction();
                    return;
                case 0x30:
                    amount.compareTo(buffer, start, length, buffer[3]);
                    SensitiveResult.assertNegative();
                    SensitiveResult.assertLessThan((short)0);
                    SensitiveResult.assertEquals((short)-1);
                    return;
                case 0x31:
                    amount.compareTo(buffer, start, length, buffer[3]);
                    SensitiveResult.assertPositive();
                    SensitiveResult.assertGreaterThan((short)0);
                    return;
                case 0x32:
                    amount.compareTo(buffer, start, length, buffer[3]);
                    SensitiveResult.assertZero();
                    return;
                case 0x33:
                    AID self = JCSystem.getAID();
                    SensitiveResult.assertEquals(self);
                    self.RIDEquals(self);
                    SensitiveResult.assertTrue();
                    self.RIDEquals(null);
                    SensitiveResult.assertFalse();
                    JCSystem.getPreviousContextAID();
                    SensitiveResult.assertEquals(null);
                    return;
                case 0x34:
                    SensitiveResult.assertEquals(null);
                    return;
                case 0x35:
                    JCSystem.getPreviousContextAID();
                    SensitiveResult.reset();
                    SensitiveResult.assertEquals(null);
                    return;
                case 0x36:
                    amount.compareTo(amount);
                    try {
                        amount.compareTo(null);
                    } catch (NullPointerException ignored) {
                        SensitiveResult.assertZero();
                    }
                    return;
                case 0x37:
                    JCSystem.getAID().RIDEquals(null);
                    SensitiveResult.assertZero();
                    return;
                case 0x38:
                    SensitiveArrays.isIntegritySensitiveArraysSupported();
                    SensitiveResult.assertFalse();
                    SensitiveArrays.isIntegritySensitive(this);
                    SensitiveResult.assertFalse();
                    Util.arrayCompare(buffer, start, buffer, start, length);
                    SensitiveResult.assertZero();
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (SecurityException e) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        } catch (NullPointerException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        } catch (ArithmeticException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        command.setOutgoingAndSend(start, length);
    }
}
