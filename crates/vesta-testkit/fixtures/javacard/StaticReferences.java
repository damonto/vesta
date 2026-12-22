package vesta.demo;

import javacard.framework.*;

public final class StaticReferences extends Applet {
    private static AID writer;
    private static Resources directory;

    public static void install(byte[] parameters, short offset, byte length) {
        new StaticReferences().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                writer = JCSystem.getAID();
                directory = Resources.getResources();
                return;
            case 0x41:
                short length = 1;
                buffer[0] = (byte)(directory == Resources.getResources() ? 1 : 0);
                if (writer != null) length += writer.getBytes(buffer, (short)1);
                command.setOutgoingAndSend((short)0, length);
                return;
            case 0x42:
                JCSystem.beginTransaction();
                directory = null;
                writer = JCSystem.getAID();
                JCSystem.abortTransaction();
                return;
            case 0x43:
                directory = null;
                writer = null;
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
