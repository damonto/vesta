package vesta.globalsender;
import javacard.framework.*;
import vesta.globalapi.Relay;

public final class Sender extends Applet {
    public static void install(byte[] p, short o, byte n) {
        new Sender().register(p, (short)(o + 1), p[o]);
    }
    public void process(APDU a) {
        if (selectingApplet()) return;
        byte[] command = a.getBuffer();
        byte n = (byte)a.setIncomingAndReceive();
        AID receiver = JCSystem.lookupAID(command, (short)5, n);
        Relay relay = (Relay)JCSystem.getAppletShareableInterfaceObject(receiver, (byte)0);
        if (command[1] == 0x41) {
            JCSystem.beginTransaction();
            Object marker = new Object();
            if (!relay.abortWith(marker) || marker != null) ISOException.throwIt((short)0x6208);
            JCSystem.beginTransaction();
            Object returned = relay.echo(null);
            if (returned == null) ISOException.throwIt((short)0x620a);
            JCSystem.abortTransaction();
            if (returned != null) ISOException.throwIt((short)0x620b);
            return;
        }
        if (command[1] == 0x42) {
            byte event = command[2];
            byte[] transientArray = JCSystem.makeTransientByteArray((short)1, event);
            command[0] = relay.lifetime(transientArray);
            a.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (command[1] == 0x43) {
            Object marker = new Object();
            if (relay.wrap(marker)[0] != marker) ISOException.throwIt((short)0x6209);
            return;
        }
        byte[] data = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
        data[0] = 19;
        if (relay.exchange(command, data, data) != data) ISOException.throwIt((short)0x6102);
        Object[] refs = (Object[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_OBJECT, (short)3);
        Object marker = new Object();
        if (relay.echo(marker) != marker || relay.echo(data) != data) ISOException.throwIt((short)0x6206);
        refs[0] = marker;
        if (relay.objects(refs) != refs || refs[1] != marker || refs[2] != relay) {
            ISOException.throwIt((short)0x6104);
        }
        byte[] made = (byte[])relay.make();
        if (made == data || made[0] != 41 || JCSystem.isTransient(made) != JCSystem.CLEAR_ON_RESET) ISOException.throwIt((short)0x6204);
        command[1] = data[0];
        a.setOutgoingAndSend((short)0, (short)2);
    }
}
