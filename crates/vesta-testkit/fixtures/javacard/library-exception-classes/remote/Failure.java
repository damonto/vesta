package vesta.demo;

import java.rmi.Remote;
import java.rmi.RemoteException;

public interface Failure extends Remote {
    void fail() throws RemoteException;
}
