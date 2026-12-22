package demo.api;

import java.rmi.Remote;
import java.rmi.RemoteException;
import javacard.framework.Shareable;

public interface Counter extends Remote, Shareable {
    Counter again() throws RemoteException;
    short[] echo(short[] words) throws RemoteException;
    short add(short left, short right) throws RemoteException;
}
