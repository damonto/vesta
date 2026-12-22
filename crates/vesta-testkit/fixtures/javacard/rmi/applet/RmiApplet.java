package vesta.demo;

import java.rmi.RemoteException;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.MultiSelectable;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class RmiApplet extends Applet implements Adder, MultiSelectable {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private RmiApplet() {
        CardRemoteObject.export(this);
        dispatcher.addService(new RMIService(this), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new RmiApplet().register(args, (short)(offset + 1), args[offset]);
    }
    public void process(APDU apdu) {
        byte[] header = apdu.getBuffer();
        if (selectingApplet() && header[3] == 0x0c) return;
        if (header[1] == 0x48) {
            CardRemoteObject.export(this);
            return;
        }
        dispatcher.process(apdu);
    }
    public boolean select(boolean active) { return true; }
    public void deselect(boolean active) {}
    public Adder self() { return this; }
    public short[] echo(short[] words) { return words; }
    public short add(short left, short right) { return (short)(left + right); }
    public void hide() { CardRemoteObject.unexport(this); }
    public void fail() throws RemoteException { throw new RemoteException(); }
}
