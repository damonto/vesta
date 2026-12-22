package vesta.demo;

import javacard.framework.*;

public final class GlobalArrays extends Applet {
    private Object field;

    public static void install(byte[] params, short offset, byte length) {
        new GlobalArrays().register(params, (short)(offset + 1), params[offset]);
    }

    private static void check(boolean condition) {
        if (!condition) ISOException.throwIt((short)0x6984);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] command = apdu.getBuffer();
        switch (command[ISO7816.OFFSET_INS]) {
        case 0x40:
            boolean[] flags = (boolean[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BOOLEAN, (short)1);
            byte[] bytes = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
            short[] words = (short[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_SHORT, (short)1);
            Object[] refs = (Object[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_OBJECT, (short)1);
            flags[0] = true;
            bytes[0] = (byte)0xa5;
            words[0] = (short)0x8531;
            refs[0] = this;
            check(flags[0] && bytes[0] == (byte)0xa5 && words[0] == (short)0x8531 && refs[0] == this);
            check(JCSystem.isTransient(refs) == JCSystem.CLEAR_ON_RESET);
            try {
                field = words;
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException expected) { }
            try {
                refs[0] = bytes;
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException expected) { }
            check(refs[0] == this && field == null);
            return;
        case 0x41:
            try {
                JCSystem.makeGlobalArray((byte)0, (short)0);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_VALUE); }
            try {
                JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)-1);
                ISOException.throwIt((short)0x6984);
            } catch (NegativeArraySizeException expected) { }
            return;
        case 0x42:
            check(!SensitiveArrays.isIntegritySensitiveArraysSupported());
            check(!SensitiveArrays.isIntegritySensitive(command));
            try {
                SensitiveArrays.makeIntegritySensitiveArray(JCSystem.ARRAY_TYPE_INT, JCSystem.MEMORY_TYPE_PERSISTENT, (short)1);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_USE); }
            check(!SensitiveArrays.isIntegritySensitive(this));
            try {
                SensitiveArrays.makeIntegritySensitiveArray(JCSystem.ARRAY_TYPE_BYTE, JCSystem.MEMORY_TYPE_PERSISTENT, (short)1);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_USE); }
            try {
                SensitiveArrays.makeIntegritySensitiveArray(JCSystem.ARRAY_TYPE_BYTE, (byte)-1, (short)0);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_VALUE); }
            try {
                SensitiveArrays.makeIntegritySensitiveArray(JCSystem.ARRAY_TYPE_BYTE, JCSystem.MEMORY_TYPE_PERSISTENT, (short)-1);
                ISOException.throwIt((short)0x6984);
            } catch (NegativeArraySizeException expected) { }
            try {
                SensitiveArrays.assertIntegrity(command);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_VALUE); }
            try {
                SensitiveArrays.clearArray(command);
                ISOException.throwIt((short)0x6984);
            } catch (SystemException e) { check(e.getReason() == SystemException.ILLEGAL_VALUE); }
            try {
                SensitiveArrays.isIntegritySensitive(null);
                ISOException.throwIt((short)0x6984);
            } catch (NullPointerException expected) { }
            check(command[ISO7816.OFFSET_INS] == 0x42);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
