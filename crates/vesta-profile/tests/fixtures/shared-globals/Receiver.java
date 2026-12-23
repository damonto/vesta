package vesta.globalreceiver;
import javacard.framework.*;
import vesta.globalapi.Relay;

public final class Receiver extends Applet implements Relay {
    private final byte[] history = new byte[1];
    public byte[] owned() { return history; }
    public static void install(byte[] p, short o, byte n) {
        new Receiver().register(p, (short)(o + 1), p[o]);
    }
    public Shareable getShareableInterfaceObject(AID caller, byte parameter) { return this; }
    public Object echo(Object value) { return value == null ? new Object() : value; }
    public boolean abortWith(Object value) {
        JCSystem.abortTransaction();
        return value == null;
    }
    public Object[] wrap(Object value) {
        Object[] result = (Object[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_OBJECT, (short)1);
        result[0] = value;
        return result;
    }
    public byte lifetime(Object value) { return JCSystem.isTransient(value); }
    public Object make() {
        byte[] a = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
        a[0] = 41;
        JCSystem.beginTransaction();
        byte[] b = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
        b[0] = 99;
        JCSystem.abortTransaction();
        if (b != null || a[0] != 41) ISOException.throwIt((short)0x6205);
        return a;
    }
    public Object[] objects(Object[] input) {
        Object marker = input[0];
        if (marker == null || marker == this) ISOException.throwIt((short)0x6103);
        try {
            input[1] = input;
            ISOException.throwIt((short)0x6105);
        } catch (SecurityException expected) {}
        try {
            if (APDU.getCurrentAPDUBuffer() != null) ISOException.throwIt((short)0x6106);
        } catch (SecurityException expected) {}
        try {
            if (marker instanceof byte[]) ISOException.throwIt((short)0x6107);
            ISOException.throwIt((short)0x6108);
        } catch (SecurityException expected) {}
        input[1] = marker;
        input[2] = this;
        return input;
    }
    public byte[] exchange(byte[] command, byte[] data, byte[] alias) {
        if (data != alias || command == data) ISOException.throwIt((short)0x6101);
        data[0] = (byte)(data[0] + command[2]);
        command[0] = alias[0];
        return data;
    }
    public void process(APDU a) {
        if (selectingApplet()) return;
        byte[] command = a.getBuffer();
        byte n = (byte)a.setIncomingAndReceive();
        AID aid = JCSystem.lookupAID(command, (short)5, n);
        Relay sibling = (Relay)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0);
        if (command[1] == 0x45) {
            byte[] first = sibling.owned();
            first[0]++;
            if (first != sibling.owned()) ISOException.throwIt((short)0x620c);
            command[0] = first[0];
            a.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (command[1] == 0x46) {
            JCSystem.beginTransaction();
            byte[] fresh = new byte[1];
            if (!sibling.abortWith(fresh) || fresh != null) ISOException.throwIt((short)0x620d);
            return;
        }
        byte[] data = new byte[1];
        data[0] = 19;
        if (command[1] == 0x44) JCSystem.beginTransaction();
        if (sibling.exchange(command, data, data) != data) ISOException.throwIt((short)0x6207);
        if (command[1] == 0x44) JCSystem.abortTransaction();
        command[1] = data[0];
        a.setOutgoingAndSend((short)0, (short)2);
    }
}
