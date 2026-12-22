package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.framework.SystemException;

public final class PersistentArray extends Applet {
    private short[] words;
    private byte[] data;
    private byte[] alias;
    private byte[] resetMemory;
    private byte[] selectionMemory;

    private PersistentArray() {
        data = new byte[4];
        Util.setShort(data, (short)0, (short)0x1122);
        Util.setShort(data, (short)2, (short)0x3344);
        alias = data;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new PersistentArray().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x60:
                if (alias != data) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                Util.arrayCopy(data, (short)0, buffer, (short)0, (short)data.length);
                command.setOutgoingAndSend((short)0, (short)data.length);
                return;
            case 0x61:
                if (command.setIncomingAndReceive() != (short)data.length)
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, alias, (short)0, (short)data.length);
                return;
            case 0x62:
                JCSystem.beginTransaction();
                alias[0] = buffer[ISO7816.OFFSET_P1];
                alias = null;
                JCSystem.abortTransaction();
                return;
            case 0x63:
                JCSystem.beginTransaction();
                alias[0] = buffer[ISO7816.OFFSET_P1];
                JCSystem.commitTransaction();
                return;
            case 0x64:
                alias = new byte[4];
                Util.arrayCopy(data, (short)0, alias, (short)0, (short)data.length);
                alias[0] = buffer[ISO7816.OFFSET_P1];
                return;
            case 0x65:
                Util.arrayCopy(data, (short)0, buffer, (short)0, (short)4);
                Util.arrayCopy(alias, (short)0, buffer, (short)4, (short)4);
                command.setOutgoingAndSend((short)0, (short)8);
                return;
            case 0x66:
                // A reference into an aborted allocation must not alias the next allocation.
                JCSystem.beginTransaction();
                byte[] discarded = new byte[1];
                JCSystem.abortTransaction();
                byte[] fresh = new byte[1];
                if (discarded != null || fresh == null || fresh[0] != 0)
                    ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x67:
                try {
                    alias = buffer;
                } catch (SecurityException expected) {
                    return;
                }
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x68:
                // Two maximum short arrays and one extra short array exceed the heap.
                short[] first = new short[32767];
                try {
                    short[] second = new short[32767];
                    short[] third = new short[3];
                    if (first == second || second == third) ISOException.throwIt(ISO7816.SW_UNKNOWN);
                } catch (SystemException failure) {
                    if (failure.getReason() == SystemException.NO_RESOURCE) return;
                    throw failure;
                }
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x6A:
                if (!JCSystem.isObjectDeletionSupported())
                    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
                byte[] scratch = new byte[32767];
                scratch[0] = 1;
                JCSystem.requestObjectDeletion();
                if (scratch[0] != 1) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x6B:
                resetMemory = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_RESET);
                selectionMemory = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
                return;
            case 0x6C:
                buffer[0] = JCSystem.isTransient(resetMemory);
                buffer[1] = JCSystem.isTransient(selectionMemory);
                buffer[2] = resetMemory[0];
                buffer[3] = selectionMemory[0];
                command.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x6D:
                JCSystem.beginTransaction();
                resetMemory[0] = buffer[ISO7816.OFFSET_P1];
                Util.arrayFillNonAtomic(selectionMemory, (short)0, (short)1, buffer[ISO7816.OFFSET_P2]);
                JCSystem.abortTransaction();
                return;
            case 0x6E:
                try {
                    alias = JCSystem.makeTransientByteArray((short)4, (byte)0);
                } catch (SystemException failure) {
                    if (failure.getReason() == SystemException.ILLEGAL_VALUE) return;
                    throw failure;
                }
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x6F:
                byte type = buffer[ISO7816.OFFSET_P1];
                byte[] reserved = new byte[32767];
                try {
                    Util.setShort(buffer, (short)0, JCSystem.getAvailableMemory(type));
                    command.setOutgoingAndSend((short)0, (short)2);
                } catch (SystemException failure) {
                    ISOException.throwIt(failure.getReason());
                }
                return;
            case 0x70:
                words = new short[3];
                JCSystem.getAvailableMemory(words, (short)1, JCSystem.MEMORY_TYPE_PERSISTENT);
                words[0] = (short)0x8001;
                return;
            case 0x71:
                for (short i = 0; i < (short)words.length; i++)
                    Util.setShort(buffer, (short)(2 * i), words[i]);
                command.setOutgoingAndSend((short)0, (short)6);
                return;
            case 0x72:
                JCSystem.beginTransaction();
                words[0] = 1;
                JCSystem.getAvailableMemory(words, (short)0, JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
                JCSystem.abortTransaction();
                return;
            case 0x73:
                words = JCSystem.makeTransientShortArray((short)3, JCSystem.CLEAR_ON_DESELECT);
                words[0] = (short)0x8001;
                return;
            case 0x74:
                try {
                    JCSystem.getAvailableMemory(words, (short)2, JCSystem.MEMORY_TYPE_PERSISTENT);
                } catch (ArrayIndexOutOfBoundsException expected) {
                    return;
                }
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                return;
            case 0x75:
                Util.setShort(buffer, (short)0, JCSystem.getMaxCommitCapacity());
                Util.setShort(buffer, (short)2, JCSystem.getUnusedCommitCapacity());
                JCSystem.beginTransaction();
                alias[0]++;
                Util.setShort(buffer, (short)4, JCSystem.getUnusedCommitCapacity());
                JCSystem.abortTransaction();
                Util.setShort(buffer, (short)6, JCSystem.getUnusedCommitCapacity());
                command.setOutgoingAndSend((short)0, (short)8);
                return;
            case 0x69:
                JCSystem.beginTransaction();
                Util.arrayFillNonAtomic(alias, (short)1, (short)1, buffer[ISO7816.OFFSET_P1]);
                alias[0] = 0;
                JCSystem.abortTransaction();
                command.setOutgoing();
                command.setOutgoingLength((short)alias.length);
                command.sendBytesLong(alias, (short)0, (short)alias.length);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
