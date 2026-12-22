package vesta.demo;

import java.rmi.RemoteException;
import javacard.framework.service.CardRemoteObject;

public final class AdderImpl extends CardRemoteObject implements Adder {
    public Adder self() { return this; }
    public short[] echo(short[] words) { return words; }
    public void fail() throws RemoteException { throw new RemoteException(); }
    public void hide() { CardRemoteObject.unexport(this); }
    public short add(short left, short right) throws RemoteException {
        return (short)(left + right);
    }
}
