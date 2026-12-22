package vesta.demo;

import java.rmi.Remote;
import java.rmi.RemoteException;

public interface Adder extends Remote {
    Adder self() throws RemoteException;
    short[] echo(short[] words) throws RemoteException;
    void fail() throws RemoteException;
    void hide() throws RemoteException;
    short add(short left, short right) throws RemoteException;
}
